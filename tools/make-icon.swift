// Renders the Airlock app icon: swift tools/make-icon.swift assets/icon.png
import AppKit

let out = CommandLine.arguments.dropFirst().first ?? "icon.png"
let S: CGFloat = 1024
let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(S), pixelsHigh: Int(S), bitsPerSample: 8,
                           samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                           bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
let ctx = NSGraphicsContext.current!.cgContext

// macOS icon grid: 824 pt body centred on a 1024 canvas
let body = CGRect(x: 100, y: 100, width: 824, height: 824)
let path = NSBezierPath(roundedRect: body, xRadius: 185, yRadius: 185)

// drop shadow
ctx.saveGState()
ctx.setShadow(offset: CGSize(width: 0, height: -12), blur: 28, color: NSColor.black.withAlphaComponent(0.35).cgColor)
NSColor.black.setFill(); path.fill()
ctx.restoreGState()

// background gradient: deep green to night blue
ctx.saveGState()
path.addClip()
NSGradient(colors: [NSColor(srgbRed: 0.10, green: 0.62, blue: 0.42, alpha: 1),
                    NSColor(srgbRed: 0.05, green: 0.30, blue: 0.36, alpha: 1),
                    NSColor(srgbRed: 0.04, green: 0.12, blue: 0.22, alpha: 1)],
           atLocations: [0, 0.55, 1], colorSpace: .sRGB)!.draw(in: body, angle: -90)
// soft top highlight
NSGradient(colors: [NSColor.white.withAlphaComponent(0.22), NSColor.white.withAlphaComponent(0)])!
    .draw(in: CGRect(x: body.minX, y: body.midY, width: body.width, height: body.height / 2), angle: -90)
// concentric rings ("airlock" door)
for (i, r) in [300.0, 360.0, 420.0].enumerated() {
    let ring = NSBezierPath(ovalIn: CGRect(x: 512 - r, y: 500 - r, width: r * 2, height: r * 2))
    ring.lineWidth = 10
    NSColor.white.withAlphaComponent(0.10 - Double(i) * 0.025).setStroke(); ring.stroke()
}
ctx.restoreGState()

// shield symbol
let cfg = NSImage.SymbolConfiguration(pointSize: 470, weight: .semibold)
    .applying(.init(paletteColors: [NSColor(srgbRed: 0.06, green: 0.33, blue: 0.36, alpha: 1), .white]))
let sym = NSImage(systemSymbolName: "lock.shield.fill", accessibilityDescription: nil)!.withSymbolConfiguration(cfg)!
let sz = sym.size
ctx.saveGState()
ctx.setShadow(offset: CGSize(width: 0, height: -10), blur: 30, color: NSColor.black.withAlphaComponent(0.35).cgColor)
sym.draw(in: CGRect(x: 512 - sz.width / 2, y: 500 - sz.height / 2, width: sz.width, height: sz.height))
ctx.restoreGState()

NSGraphicsContext.restoreGraphicsState()
try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: out))
print("wrote \(out)")
