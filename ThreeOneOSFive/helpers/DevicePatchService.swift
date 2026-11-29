import CryptoKit
import Darwin
import Foundation

enum DevicePatchService {
    private static let avatarRelativeDir = "Documents/contentcache/Compulsory/ios/gameassetbundles/avatar"
    private static let optionalAvatarRelativeDir = "Documents/contentcache/Optional/ios/gameassetbundles/avatar"

    static func apply(project: PatchProject) throws -> PatchTransactionReceipt {
        let bundleIDs = orderedBundleIdentifiers(in: project)
        return try withResolvedContainers(bundleIDs: bundleIDs, project: project) { roots in
            let expandedProject = expandAvatarAssetIndexerRules(in: project, roots: roots)
            return try PatchTransaction.apply(
                project: expandedProject,
                backupRoot: try PatchProjectLibrary.backupRootURL(),
                containerResolver: { bundleID in
                    guard let root = roots[bundleID] else {
                        throw PatchPackageError.targetAppUnavailable(bundleID)
                    }
                    return root
                }
            )
        }
    }

    static func restore(receipt: PatchTransactionReceipt) throws {
        let bundleIDs = try PatchTransaction.requiredBundleIdentifiers(for: receipt)
        try withResolvedContainers(bundleIDs: bundleIDs) { roots in
            try PatchTransaction.restore(
                receipt: receipt,
                containerResolver: { bundleID in
                    guard let root = roots[bundleID] else {
                        throw PatchPackageError.targetAppUnavailable(bundleID)
                    }
                    return root
                }
            )
            // Remote-only packages must not leave original backups or journals
            // behind after a successful CLEAN/restore.
            try? PatchTransaction.discardBackup(for: receipt)
        }
    }

    static func restoreAll(
        projectID: UUID?,
        project: PatchProject? = nil,
        targetBundleID: String,
        fallbackTargetPaths: [String] = []
    ) throws {
        let backupRoot = try PatchProjectLibrary.backupRootURL()
        var targetPaths = Set<String>(fallbackTargetPaths)
        if let project {
            for rule in project.rules where rule.bundleID == targetBundleID || project.allBundleIdentifiers.contains(targetBundleID) {
                targetPaths.insert(rule.relativePath)
            }
        }

        let receipts = PatchTransaction.allActiveReceipts(
            projectID: projectID,
            backupRoot: backupRoot,
            targetBundleID: targetBundleID,
            targetRelativePaths: targetPaths
        )

        var requiredBundles = Set<String>([targetBundleID])
        for receipt in receipts {
            if let bundles = try? PatchTransaction.requiredBundleIdentifiers(for: receipt) {
                requiredBundles.formUnion(bundles)
            }
        }

        try withResolvedContainers(bundleIDs: Array(requiredBundles), project: project) { roots in
            var firstError: Error?
            for receipt in receipts {
                do {
                    try PatchTransaction.restore(
                        receipt: receipt,
                        containerResolver: { bundleID in
                            guard let root = roots[bundleID] else {
                                throw PatchPackageError.targetAppUnavailable(bundleID)
                            }
                            return root
                        }
                    )
                    try? PatchTransaction.discardBackup(for: receipt)
                } catch {
                    if firstError == nil {
                        firstError = error
                    }
                }
            }

            if let targetRoot = roots[targetBundleID] {
                for avatarDir in [avatarRelativeDir, optionalAvatarRelativeDir] {
                    let avatarURL = targetRoot.appendingPathComponent(avatarDir, isDirectory: true)
                    let entries = listEntriesInContainerDirectory(avatarURL, containerRoot: targetRoot)
                    for entry in entries where entry.hasPrefix("assetindexer.") && !entry.hasPrefix(".3105-") {
                        let rel = "\(avatarDir)/\(entry)"
                        targetPaths.insert(rel)
                        _ = ContainerStore.grantContainerAccess(avatarURL.appendingPathComponent(entry).path)
                    }
                }
                if !targetPaths.isEmpty {
                    do {
                        try PatchTransaction.ensureOriginalsRestored(
                            bundleID: targetBundleID,
                            relativePaths: Array(targetPaths),
                            backupRoot: backupRoot,
                            containerRoot: targetRoot
                        )
                        firstError = nil
                    } catch {
                        if firstError == nil {
                            firstError = error
                        }
                    }
                }
            }

            if let firstError {
                throw firstError
            }
        }
    }

    static func latestReceipt(projectID: UUID, targetBundleID: String? = nil) -> PatchTransactionReceipt? {
        guard let backupRoot = try? PatchProjectLibrary.backupRootURL() else { return nil }
        return PatchTransaction.latestReceipt(
            projectID: projectID,
            backupRoot: backupRoot,
            targetBundleID: targetBundleID
        )
    }

    private static func orderedBundleIdentifiers(in project: PatchProject) -> [String] {
        project.allBundleIdentifiers
    }

    static func listEntriesInContainerDirectory(_ dirURL: URL, containerRoot: URL) -> [String] {
        ContainerStore.grantPathHierarchyAccess(dirURL.path, containerRoot: containerRoot.path)
        _ = ContainerStore.grantContainerAccess(dirURL.path)

        if let names = try? FileManager.default.contentsOfDirectory(atPath: dirURL.path), !names.isEmpty {
            return names
        }

        if let dirp = opendir(dirURL.path) {
            defer { closedir(dirp) }
            var names: [String] = []
            while let entry = readdir(dirp) {
                let name = withUnsafePointer(to: &entry.pointee.d_name) {
                    $0.withMemoryRebound(to: CChar.self, capacity: Int(entry.pointee.d_namlen) + 1) {
                        String(cString: $0)
                    }
                }
                if name != "." && name != ".." && !name.isEmpty {
                    names.append(name)
                }
            }
            if !names.isEmpty {
                return names
            }
        }

        let enumerated = ContainerStore.enumerateDirectories(path: dirURL.path)
        if !enumerated.isEmpty {
            return enumerated.map { ($0 as NSString).lastPathComponent }.filter { !$0.isEmpty }
        }
        return []
    }

    private static func withResolvedContainers<T>(
        bundleIDs: [String],
        project: PatchProject? = nil,
        operation: ([String: URL]) throws -> T
    ) throws -> T {
        var roots: [String: URL] = [:]

        let subpathsToUnlock = [
            "Documents",
            "Documents/contentcache",
            "Documents/contentcache/Compulsory",
            "Documents/contentcache/Compulsory/ios",
            "Documents/contentcache/Compulsory/ios/gameassetbundles",
            "Documents/contentcache/Compulsory/ios/gameassetbundles/avatar",
            "Documents/contentcache/Optional",
            "Documents/contentcache/Optional/ios",
            "Documents/contentcache/Optional/ios/gameassetbundles",
            "Documents/contentcache/Optional/ios/gameassetbundles/avatar"
        ]

        for bundleID in bundleIDs {
            var resolvedPath = ContainerStore.resolveAppContainerPath(bundleID: bundleID)
            if resolvedPath == nil || !ContainerStore.isApplicationContainerPath(resolvedPath ?? "") {
                ContainerStore.invalidateCachedContainerPath(bundleID: bundleID)
                _ = ContainerStore.grantContainerAccess(ContainerStore.appDataRoot)
                _ = ContainerStore.grantContainerAccess("/private" + ContainerStore.appDataRoot)
                resolvedPath = ContainerStore.resolveAppContainerPath(bundleID: bundleID)
            }
            guard let path = resolvedPath,
                  ContainerStore.isApplicationContainerPath(path) else {
                throw PatchPackageError.targetAppUnavailable(bundleID)
            }
            let canonicalRoot = PatchPathValidator.canonicalFileURL(URL(fileURLWithPath: path, isDirectory: true))
            _ = ContainerStore.grantContainerAccess(path)
            _ = ContainerStore.grantContainerAccess(canonicalRoot.path)
            for sub in subpathsToUnlock {
                let subURL = canonicalRoot.appendingPathComponent(sub, isDirectory: true)
                _ = ContainerStore.grantContainerAccess(subURL.path)
            }
            if let project {
                for dir in project.directories where dir.bundleID == bundleID {
                    let dirURL = canonicalRoot.appendingPathComponent(dir.relativePath, isDirectory: true)
                    ContainerStore.grantPathHierarchyAccess(dirURL.path, containerRoot: canonicalRoot.path)
                }
                for rule in project.rules where rule.bundleID == bundleID {
                    let ruleURL = canonicalRoot.appendingPathComponent(rule.relativePath, isDirectory: false)
                    ContainerStore.grantPathHierarchyAccess(ruleURL.path, containerRoot: canonicalRoot.path)
                }
            }
            roots[bundleID] = canonicalRoot
        }
        return try operation(roots)
    }

    private static func expandAvatarAssetIndexerRules(
        in project: PatchProject,
        roots: [String: URL]
    ) -> PatchProject {
        var expandedRules: [PatchRule] = []
        var existingKeys = Set<String>()

        func appendRule(_ rule: PatchRule) {
            let key = "\(rule.bundleID.lowercased())::\(rule.relativePath)"
            guard existingKeys.insert(key).inserted else { return }
            expandedRules.append(rule)
        }

        for rule in project.rules {
            guard let root = roots[rule.bundleID] else {
                appendRule(rule)
                continue
            }
            let targetFileURL = root.appendingPathComponent(rule.relativePath)
            ContainerStore.grantPathHierarchyAccess(targetFileURL.path, containerRoot: root.path)

            if rule.relativePath.hasPrefix(avatarRelativeDir + "/") || rule.relativePath.hasPrefix(optionalAvatarRelativeDir + "/") {
                var discoveredAvatarRules: [PatchRule] = []
                for avatarDir in [avatarRelativeDir, optionalAvatarRelativeDir] {
                    let avatarURL = root.appendingPathComponent(avatarDir, isDirectory: true)
                    let entries = listEntriesInContainerDirectory(avatarURL, containerRoot: root)
                    for entry in entries.sorted() where entry.hasPrefix("assetindexer.") && !entry.hasPrefix(".3105-") {
                        let candidateRel = "\(avatarDir)/\(entry)"
                        let entryURL = avatarURL.appendingPathComponent(entry)
                        _ = ContainerStore.grantContainerAccess(entryURL.path)
                        let ruleID = (candidateRel == rule.relativePath)
                            ? rule.id
                            : deterministicRuleUUID(bundleID: rule.bundleID, relativePath: candidateRel)
                        discoveredAvatarRules.append(
                            PatchRule(
                                id: ruleID,
                                bundleID: rule.bundleID,
                                relativePath: candidateRel,
                                replacementFilename: entry,
                                replacementData: rule.replacementData
                            )
                        )
                    }
                }
                if !discoveredAvatarRules.isEmpty {
                    for r in discoveredAvatarRules {
                        appendRule(r)
                    }
                } else {
                    appendRule(rule)
                }
                continue
            }

            // Dynamic prefix matching for hashed bundles in gameassetbundles (e.g. cache_res.*, shaders.*)
            // when the device's game build uses a different hash suffix than the package rule.
            let parentURL = targetFileURL.deletingLastPathComponent()
            let targetFilename = targetFileURL.lastPathComponent
            let targetExists = FileManager.default.fileExists(atPath: targetFileURL.path) || access(targetFileURL.path, F_OK) == 0
            if !targetExists,
               rule.relativePath.contains("gameassetbundles/"),
               let dotIndex = targetFilename.firstIndex(of: ".") {
                let prefix = String(targetFilename[..<targetFilename.index(after: dotIndex)])
                if prefix.count >= 4 {
                    let parentRel = (rule.relativePath as NSString).deletingLastPathComponent
                    let entries = listEntriesInContainerDirectory(parentURL, containerRoot: root)
                    let matchingEntries = entries.sorted().filter {
                        $0.hasPrefix(prefix) && !$0.hasPrefix(".3105-")
                    }
                    if !matchingEntries.isEmpty {
                        for entry in matchingEntries {
                            let candidateRel = "\(parentRel)/\(entry)"
                            let entryURL = parentURL.appendingPathComponent(entry)
                            _ = ContainerStore.grantContainerAccess(entryURL.path)
                            appendRule(
                                PatchRule(
                                    id: deterministicRuleUUID(bundleID: rule.bundleID, relativePath: candidateRel),
                                    bundleID: rule.bundleID,
                                    relativePath: candidateRel,
                                    replacementFilename: entry,
                                    replacementData: rule.replacementData
                                )
                            )
                        }
                        continue
                    }
                }
            }

            appendRule(rule)
        }

        return PatchProject(
            id: project.id,
            name: project.name,
            createdAt: project.createdAt,
            updatedAt: project.updatedAt,
            bundleIdentifiers: project.bundleIdentifiers,
            directories: project.directories,
            rules: expandedRules
        )
    }

    private static func deterministicRuleUUID(bundleID: String, relativePath: String) -> UUID {
        let seed = Array(SHA256.hash(data: Data("\(bundleID)|\(relativePath)".utf8)).prefix(16))
        var bytes: uuid_t = (
            seed[0], seed[1], seed[2], seed[3],
            seed[4], seed[5],
            (seed[6] & 0x0F) | 0x40, seed[7],
            (seed[8] & 0x3F) | 0x80, seed[9],
            seed[10], seed[11], seed[12], seed[13], seed[14], seed[15]
        )
        return withUnsafePointer(to: &bytes) {
            $0.withMemoryRebound(to: uuid_t.self, capacity: 1) { UUID(uuid: $0.pointee) }
        }
    }
}
