import SwiftUI
import UIKit

@main
struct ThreeOneOSFiveApp: App {
    @StateObject private var appState = AppState()
    @StateObject private var licenseManager = LicenseManager()
    @StateObject private var patchDraftCoordinator = PatchDraftCoordinator()
    @StateObject private var fileOperationCoordinator = FileOperationCoordinator();
    @AppStorage(AppLanguage.storageKey) private var languageCode = AppLanguage.english.rawValue
    @AppStorage("vesperWelcomeShownOnce") private var hasShownWelcome = false
    @State private var showWelcome = false
    @State private var updateRequired = false
    @State private var releaseDownloadURL: URL?
    @State private var releaseUpdateMessage = "IPA UPDATED, PLEASE DOWNLOAD NEW VERSION"
    @State private var identityViolation: Bool
    @Environment(\.scenePhase) private var scenePhase

    init() {
        setupLogCapture()
        // Bundle name, executable name, display name and icon may differ after
        // signing/repackaging; do not block or terminate the app for that.
        _identityViolation = State(initialValue: false)
        log("app: JXZUE SENSI launching — iOS \(AppInfo.osVersion) (\(AppInfo.osBuild)) \(AppInfo.machineName)")
    }

    private var language: AppLanguage {
        AppLanguage(rawValue: languageCode) ?? .english
    }

    var body: some Scene {
        WindowGroup {
            if updateRequired {
                VesperBuildUpdateRequiredView(downloadURL: releaseDownloadURL, message: releaseUpdateMessage)
            } else if identityViolation {
                VesperSecurityAlertView()
            } else {
                Group {
                    if licenseManager.isActive {
                        ZStack {
                            ContentView()
                                .environmentObject(licenseManager)
                            if showWelcome {
                                WelcomeView()
                                    .zIndex(1)
                            }
                        }
                    } else {
                        LicenseActivationView(manager: licenseManager)
                    }
                }
                .environmentObject(appState)
                .environmentObject(patchDraftCoordinator)
                .environmentObject(fileOperationCoordinator)
                .environment(\.appLanguage, language)
                .environment(\.locale, language.locale)
            .onChange(of: licenseManager.isActive) { active in
                guard active else { return }
                appState.detectSupport()
                presentWelcomeOnce()
            }
            .onAppear {
                checkReleasePolicy()
                if licenseManager.isActive {
                    appState.detectSupport()
                    presentWelcomeOnce()
                }
                licenseManager.beginLaunchSession()
            }
            .onChange(of: scenePhase) { phase in
                if phase == .active {
                    checkReleasePolicy()
                    guard licenseManager.hasRememberedKey else { return }
                    licenseManager.beginLaunchSession()
                } else {
                    licenseManager.cancelPendingSilentCheck()
                }
            }
            .onOpenURL { url in
                patchDraftCoordinator.presentImport(url)
            }
            .preferredColorScheme(.dark)
            }
        }
    }

    private func presentWelcomeOnce() {
        guard !hasShownWelcome else { return }
        hasShownWelcome = true
        showWelcome = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.85) {
            showWelcome = false
        }
    }

    private func checkReleasePolicy() {
        Task {
            guard let policy = try? await VesperDashRemoteSync.fetchReleasePolicy() else {
                // Keep existing behavior during temporary network outages.
                return
            }
            let currentBuild = Int(Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "0") ?? 0
            let blocked = policy.minimumBuild > 0 && currentBuild < policy.minimumBuild
            await MainActor.run {
                updateRequired = blocked
                releaseDownloadURL = policy.downloadURL
                releaseUpdateMessage = policy.displayUpdateMessage
            }
        }
    }
}

private struct VesperBuildUpdateRequiredView: View {
    let downloadURL: URL?
    let message: String

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            VStack(spacing: 18) {
                Image(systemName: "arrow.down.app.fill")
                    .font(.system(size: 46, weight: .semibold))
                    .foregroundStyle(AppTheme.accent)
                Text(message)
                    .font(.system(size: 21, weight: .black, design: .rounded))
                    .tracking(0.7)
                    .foregroundStyle(.white)
                    .multilineTextAlignment(.center)
                Text("This build is no longer supported. Download the latest IPA to continue.")
                    .font(.system(size: 15, weight: .medium))
                    .foregroundStyle(.white.opacity(0.75))
                    .multilineTextAlignment(.center)
                if let downloadURL {
                    Link(destination: downloadURL) {
                        Text("DOWNLOAD NEW VERSION")
                            .font(.system(size: 14, weight: .bold))
                            .tracking(0.8)
                            .foregroundStyle(.black)
                            .padding(.horizontal, 22)
                            .padding(.vertical, 14)
                            .background(AppTheme.accent, in: Capsule())
                    }
                    .padding(.top, 4)
                }
            }
            .padding(28)
            .frame(maxWidth: 360)
            .background(.white.opacity(0.07), in: RoundedRectangle(cornerRadius: 24, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 24, style: .continuous).stroke(.white.opacity(0.14), lineWidth: 1))
            .padding(24)
        }
        .preferredColorScheme(.dark)
        .accessibilityIdentifier("vesper-build-update-required")
    }
}

private struct VesperSecurityAlertView: View {
    private let message = "The external name or bundle identifier was modified. For security reasons, this product cannot be used after those changes."

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            VStack(alignment: .leading, spacing: 12) {
                Text("Security Alert")
                    .font(.system(size: 20, weight: .bold))
                    .foregroundStyle(.white)
                Text(message)
                    .font(.system(size: 16))
                    .foregroundStyle(.white.opacity(0.9))
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(24)
            .frame(maxWidth: 340, alignment: .leading)
            .background(Color(uiColor: .secondarySystemBackground), in: RoundedRectangle(cornerRadius: 18))
            .overlay(RoundedRectangle(cornerRadius: 18).stroke(.white.opacity(0.18), lineWidth: 1))
            .padding(.horizontal, 28)
        }
        .preferredColorScheme(.dark)
        .onAppear {
            log("integrity: legacy identity alert disabled")
        }
    }
}

class AppState: ObservableObject {
    @Published var exploitStatus: ExploitStatus = .notStarted
    @Published var unsupportedMessage: String?
    @Published var kernelExploitRunning = false

    private var autoRunAttempted = false

    var kernelExploitApplicable: Bool {
        KernelExploit.isApplicable(
            major: AppInfo.versionTuple.major,
            minor: AppInfo.versionTuple.minor,
            patch: AppInfo.versionTuple.patch,
            build: AppInfo.osBuild
        )
    }

    var isSupported: Bool { unsupportedMessage == nil }

    func detectSupport() {
        let v = AppInfo.versionTuple
        let supported = ExploitSupportPolicy.isSupported(
            major: v.major,
            minor: v.minor,
            patch: v.patch,
            build: AppInfo.osBuild
        )
#if targetEnvironment(simulator)
        if ProcessInfo.processInfo.arguments.contains("--simulate-access") {
            exploitStatus = .success(method: "Simulator preview")
        }
#endif

        unsupportedMessage = supported ? nil : "iOS \(AppInfo.osVersion) (\(AppInfo.osBuild))"
        if let unsupportedMessage {
            exploitStatus = .unsupported(unsupportedMessage)
            return
        }

        let applicable = KernelExploit.isApplicable(
            major: v.major,
            minor: v.minor,
            patch: v.patch,
            build: AppInfo.osBuild
        )
        guard applicable else { return }

        refreshKernelExploitStatus()
        maybeAutoRunKernelExploit()
    }

    private func maybeAutoRunKernelExploit() {
        guard !kernelExploitRunning,
              !exploitStatus.isSuccess,
              !exploitStatus.isFailed,
              !autoRunAttempted else { return }
        autoRunAttempted = true
        log("app: starting kernel exploit automatically")
        runKernelExploitIfNeeded()
    }

    private func refreshKernelExploitStatus() {
        guard !kernelExploitRunning else { return }

        if KernelExploit.requiresSandboxEscape {
            if KernelExploit.hasSandboxAccess() {
                if !exploitStatus.isSuccess {
                    exploitStatus = .success(method: "kexploit")
                    log("app: existing sandbox access is still active; skipping kernel exploit")
                }
                return
            }
            let bqProbe = ContainerStore.grantContainerAccess(ContainerStore.appDataRoot)
            if bqProbe >= 0 {
                if !exploitStatus.isSuccess {
                    exploitStatus = .success(method: "MCM / bad_query")
                    log("app: MCM / bad_query container access verified")
                }
                return
            }
            if exploitStatus.isSuccess {
                exploitStatus = .notStarted
                log("app: sandbox access is no longer active")
            }
        }
    }

    func runKernelExploitIfNeeded() {
        refreshKernelExploitStatus()
        guard !kernelExploitRunning,
              !exploitStatus.isSuccess,
              !exploitStatus.isFailed else { return }
        kernelExploitRunning = true
        exploitStatus = .notStarted
        log("app: running kernel exploit on background...")
        DispatchQueue.global(qos: .userInitiated).async {
            let bqProbe = ContainerStore.grantContainerAccess(ContainerStore.appDataRoot)
            if bqProbe >= 0 {
                DispatchQueue.main.async {
                    self.kernelExploitRunning = false
                    self.exploitStatus = .success(method: "MCM / bad_query")
                    log("app: container access active via MCM / bad_query")
                }
                return
            }
            let ok = KernelExploit.run()
            let fallbackMCM = MCMBridgeAvailable()
            DispatchQueue.main.async {
                self.kernelExploitRunning = false
                if ok {
                    self.exploitStatus = .success(method: "kexploit")
                    if KernelExploit.requiresSandboxEscape {
                        log("app: kernel exploit success — sandbox access verified")
                    } else {
                        log("app: kernel exploit success — kernel access active")
                    }
                } else if fallbackMCM {
                    self.exploitStatus = .success(method: "MCMBridge")
                    log("app: using MCMBridge container activation")
                } else {
                    self.exploitStatus = .failed(method: "kexploit", code: -1)
                    log("app: kernel exploit failed — relaunch the app before retrying")
                }
            }
        }
    }
}


private struct WelcomeView: View {
    var body: some View {
        ZStack {
            AnimatedHyperBackdrop().ignoresSafeArea()
            VStack(spacing: 16) {
                Image("VesperEmblem")
                    .resizable()
                    .scaledToFit()
                    .frame(height: 112)
                    .clipShape(RoundedRectangle(cornerRadius: 24, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 24, style: .continuous).stroke(AppTheme.heroBorder.opacity(0.8), lineWidth: 1.2))
                    .shadow(color: AppTheme.accent.opacity(0.45), radius: 16)
                Text("WELCOME TO JXZUE SENSI")
                    .font(.system(size: 20, weight: .black, design: .rounded))
                    .tracking(1.2)
                    .foregroundStyle(.white)
                    .multilineTextAlignment(.center)
                Text("PANEL PRIVADO")
                    .font(.system(size: 10, weight: .black, design: .rounded))
                    .tracking(1.4)
                    .foregroundStyle(AppTheme.secondaryAccent)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 5)
                    .background(AppTheme.tabInactiveBackground, in: Capsule())
                    .overlay(Capsule().stroke(AppTheme.pillBorder, lineWidth: 1))
            }
            .padding(28)
            .background(AppTheme.cardGradient, in: RoundedRectangle(cornerRadius: 28, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 28, style: .continuous).stroke(AppTheme.heroBorder.opacity(0.65), lineWidth: 1.2))
            .shadow(color: AppTheme.accent.opacity(0.28), radius: 24, y: 10)
            .padding(24)
        }
        .preferredColorScheme(.dark)
        .accessibilityIdentifier("vesper-welcome-screen")
    }
}
