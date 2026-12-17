import SwiftUI

@main
struct JingChuangAppMain: App {
    @State private var appState = AppState()

    var body: some Scene {
        WindowGroup {
            RootTabView(appState: appState)
                .tint(JingTheme.accent)
                .task {
                    await appState.onLaunch()
                }
        }
    }
}
