import SwiftUI

enum SilentSeaTab: String, CaseIterable {
    case terminal = "Terminal"
    case packages = "Python"
    case pairing = "Pairing"
    case signing = "Signing"
}

struct ContentView: View {
    @State private var tab: SilentSeaTab = .terminal

    var body: some View {
        TabView(selection: $tab) {
            TerminalView()
                .tabItem { Label("Terminal", systemImage: "terminal") }
                .tag(SilentSeaTab.terminal)
            PackageView()
                .tabItem { Label("Python", systemImage: "shippingbox") }
                .tag(SilentSeaTab.packages)
            PairingView()
                .tabItem { Label("Pairing", systemImage: "iphone.and.arrow.forward") }
                .tag(SilentSeaTab.pairing)
            SigningView()
                .tabItem { Label("Signing", systemImage: "signature") }
                .tag(SilentSeaTab.signing)
        }
    }
}

struct TerminalView: View {
    @State private var command = ""
    @State private var output = "SilentSea 1.0\nType \"help\" to begin."

    var body: some View {
        NavigationStack {
            VStack(spacing: 12) {
                ScrollView {
                    Text(output)
                        .font(.system(size: 14, weight: .regular, design: .monospaced))
                        .foregroundStyle(.green)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding()
                }
                HStack {
                    Text("$")
                        .font(.system(.body, design: .monospaced))
                        .foregroundStyle(.green)
                    TextField("Enter command", text: $command)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.system(.body, design: .monospaced))
                        .submitLabel(.send)
                        .onSubmit(runCommand)
                    Button(action: runCommand) {
                        Image(systemName: "arrow.up.circle.fill")
                    }
                }
                .padding(.horizontal)
                .padding(.bottom)
            }
            .background(Color(red: 0.02, green: 0.04, blue: 0.07))
            .navigationTitle("SilentSea")
        }
    }

    private func runCommand() {
        let text = command.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return }
        let response: String

        switch text {
        case "help":
            response = "help     Show commands\necho     Print text\npwd      Working directory\nls       List files\ndate     Current date\npython   Python environment status\nclear    Clear terminal"
        case "clear":
            output = ""
            command = ""
            return
        case "pwd":
            response = "/Users/iphone/SilentSea"
        case "ls":
            response = "Documents  Scripts  Packages  Output"
        case "date":
            response = Date.now.formatted(date: .long, time: .standard)
        case "python":
            response = "Python support: connect a Python runtime before executing scripts."
        case _ where text.hasPrefix("echo "):
            response = String(text.dropFirst(5))
        default:
            response = "Command not available in the mobile shell: \(text)"
        }

        output += "\n$ \(text)\n\(response)"
        command = ""
    }
}

struct PackageView: View {
    private let packages = ["pip", "setuptools", "wheel"]

    var body: some View {
        NavigationStack {
            List(packages, id: \.self) { package in
                HStack {
                    Image(systemName: "cube")
                    Text(package)
                        .font(.system(.body, design: .monospaced))
                    Spacer()
                    Text("Ready")
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Python Packages")
        }
    }
}

struct PairingView: View {
    var body: some View {
        NavigationStack {
            List {
                Section("Local device") {
                    Label("Unlock iPhone", systemImage: "lock.open")
                    Label("Trust this computer", systemImage: "laptopcomputer")
                    Label("Verify pairing record", systemImage: "checkmark.seal")
                }
                Section("Pairing tools") {
                    Label("Xcode Devices and Simulators", systemImage: "macwindow")
                    Label("USB or Wi-Fi pairing", systemImage: "antenna.radiowaves.left.and.right")
                }
            }
            .navigationTitle("Pairing")
        }
    }
}

struct SigningView: View {
    var body: some View {
        NavigationStack {
            Form {
                Section("App configuration") {
                    Text("Bundle ID: com.yourname.silentsea")
                    Text("Destination: iOS")
                }
                Section("Signing") {
                    Label("Apple ID: sign in with Xcode", systemImage: "person.badge.key")
                    Label("Team: select in Signing & Capabilities", systemImage: "person.3")
                    Label("Provisioning: automatic", systemImage: "doc.badge.gearshape")
                }
                Section("Export") {
                    Label("Archive the app", systemImage: "archivebox")
                    Label("Distribute > App Store Connect or Development", systemImage: "square.and.arrow.up")
                }
            }
            .navigationTitle("Signing")
        }
    }
}

#Preview {
    ContentView()
}
