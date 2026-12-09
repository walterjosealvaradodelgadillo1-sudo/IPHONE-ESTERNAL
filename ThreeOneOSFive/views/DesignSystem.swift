import SwiftUI

enum AppTheme {
    // Jxzue Sensi emerald cyber palette adapted from Jxzue_Sensi_con_texturas_1
    static let accent = Color(red: 0.125, green: 0.902, blue: 0.420) // #20e66b
    static let secondaryAccent = Color(red: 0.553, green: 0.961, blue: 0.678) // #8df5ad
    static let pageBackground = Color(red: 0.008, green: 0.027, blue: 0.016) // #020704
    static let consoleBackground = Color(red: 0.027, green: 0.075, blue: 0.043) // #07130b
    static let referenceCard = Color(red: 0.031, green: 0.094, blue: 0.055).opacity(0.84)
    static let cardTop = Color(red: 0.047, green: 0.133, blue: 0.075).opacity(0.84) // rgba(12,34,19,.84)
    static let cardBottom = Color(red: 0.012, green: 0.059, blue: 0.031).opacity(0.86) // rgba(3,15,8,.86)
    static let cardBorder = Color(red: 0.208, green: 0.388, blue: 0.267) // #356344
    static let heroBorder = Color(red: 0.212, green: 0.851, blue: 0.471) // #36d978
    static let pillBorder = Color(red: 0.141, green: 0.478, blue: 0.263) // #247a43
    static let tabInactiveBackground = Color(red: 0.063, green: 0.125, blue: 0.086) // #102016
    static let tabInactiveBorder = Color(red: 0.157, green: 0.380, blue: 0.231) // #28613b
    static let tabActiveStart = Color(red: 0.031, green: 0.482, blue: 0.208) // #087b35
    static let tabActiveEnd = Color(red: 0.125, green: 0.776, blue: 0.361) // #20c65c
    static let tabActiveBorder = Color(red: 0.569, green: 0.961, blue: 0.678) // #91f5ad
    static let mutedText = Color(red: 0.663, green: 0.773, blue: 0.690) // #a9c5b0
    static let paper = Color.white
    static let ink = Color(red: 0.012, green: 0.043, blue: 0.024)
    static let pageInset: CGFloat = 16
    static let rowIconSize: CGFloat = 17
    static let rowIconFrame: CGFloat = 28
    static let fileRowIconSize: CGFloat = 17
    static let fileRowIconFrame: CGFloat = 30
    static let fileRowHeight: CGFloat = 60
    static let appIconSize: CGFloat = 32
    static let emptyIconSize: CGFloat = 30
    static let selectionIconSize: CGFloat = 18

    static var cardGradient: LinearGradient {
        LinearGradient(
            colors: [cardTop, cardBottom],
            startPoint: .topLeading,
            endPoint: .bottomTrailing
        )
    }

    static var activeTabGradient: LinearGradient {
        LinearGradient(
            colors: [tabActiveStart, tabActiveEnd],
            startPoint: .leading,
            endPoint: .trailing
        )
    }

    static func tabFillGradient(isSelected: Bool) -> LinearGradient {
        if isSelected {
            return activeTabGradient
        }
        return LinearGradient(
            colors: [tabInactiveBackground, tabInactiveBackground],
            startPoint: .leading,
            endPoint: .trailing
        )
    }
}

struct AppRowIcon: View {
    let systemName: String
    var tint: Color = AppTheme.accent
    var symbolSize: CGFloat = AppTheme.rowIconSize
    var frameSize: CGFloat = AppTheme.rowIconFrame

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .fill(tint.opacity(0.12))
            Image(systemName: systemName)
                .font(.system(size: symbolSize, weight: .medium))
                .foregroundStyle(tint)
        }
        .frame(width: frameSize, height: frameSize)
        .accessibilityHidden(true)
    }
}

struct AppSearchField: View {
    @Binding var text: String
    let prompt: String
    let clearLabel: String

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 14, weight: .medium))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)

            TextField(prompt, text: $text)
                .font(.body)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .submitLabel(.search)

            if !text.isEmpty {
                Button {
                    text = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundStyle(.tertiary)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(clearLabel)
            }
        }
        .padding(.horizontal, 11)
        .frame(minHeight: 36)
        .background(
            Color(uiColor: .secondarySystemFill),
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .padding(.horizontal, AppTheme.pageInset)
        .padding(.vertical, 8)
        .background(.bar)
    }
}

struct AppLogo: View {
    var size: CGFloat = 44

    var body: some View {
        Group {
            if let icon = UIImage(named: "VesperEmblem")
                ?? UIImage(named: "VesperLogo")
                ?? UIImage(named: "AppIcon60x60")
                ?? Bundle.main.path(forResource: "AppIcon60x60@2x", ofType: "png").flatMap(UIImage.init(contentsOfFile:))
                ?? UIImage(named: "AppIcon") {
                Image(uiImage: icon)
                    .resizable()
                    .scaledToFill()
            } else {
                Image(systemName: "slider.horizontal.3")
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(.white)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(Color.black)
            }
        }
        .frame(width: size, height: size)
        .clipShape(RoundedRectangle(cornerRadius: size * 0.22, style: .continuous))
        .accessibilityHidden(true)
    }
}
