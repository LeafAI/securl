import Cocoa
import FlutterMacOS

class MainFlutterWindow: NSWindow {
  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    let windowFrame = self.frame
    self.contentViewController = flutterViewController
    self.setFrame(windowFrame, display: true)

    RegisterGeneratedPlugins(registry: flutterViewController)

    // The file chooser of the set-up.
    FlutterMethodChannel(name: "securl/files", binaryMessenger: flutterViewController.engine.binaryMessenger)
      .setMethodCallHandler { [weak self] _, result in
        guard let self else { return result(nil) }
        let panel = NSOpenPanel()
        panel.message = "Choose a securl package (.pkg, .rpm or .deb)"
        panel.allowsMultipleSelection = false
        panel.beginSheetModal(for: self) { r in result(r == .OK ? panel.url?.path : nil) }
      }

    super.awakeFromNib()
  }
}
