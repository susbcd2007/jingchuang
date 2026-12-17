import SwiftUI

struct RootTabView: View {
    @Bindable var appState: AppState

    var body: some View {
        TabView(selection: $appState.selectedTab) {
            DashboardView(appState: appState)
                .tabItem {
                    Label("控制中心", systemImage: "shield.lefthalf.filled")
                }
                .tag(AppTab.dashboard)

            IsolatedBrowserView(appState: appState)
                .tabItem {
                    Label("隔离浏览器", systemImage: "safari")
                }
                .tag(AppTab.browser)

            ProxyProfilesView(appState: appState)
                .tabItem {
                    Label("代理路线", systemImage: "point.3.connected.trianglepath.dotted")
                }
                .tag(AppTab.profiles)
        }
        .sheet(isPresented: $appState.showAuditSheet) {
            AuditSheetView(appState: appState)
        }
        .sheet(isPresented: $appState.showHelpSheet) {
            HelpSheetView()
        }
    }
}
