import AppKit
let appName = CommandLine.arguments[1]

let canvas = NSRect(x: 0, y: 0, width: 640, height: 360)
func color(_ hex: Int) -> NSColor {
    NSColor(srgbRed: CGFloat(hex >> 16)/255, green: CGFloat(hex >> 8 & 255)/255,
            blue: CGFloat(hex & 255)/255, alpha: 1)
}
func center(_ text: String, y: CGFloat, size: CGFloat, weight: NSFont.Weight, ink: Int) {
    var label = NSAttributedString(string: text, attributes: [
        .font: NSFont.systemFont(ofSize: size, weight: weight), .foregroundColor: color(ink)])
    if label.size().width > 600 {
        let fit = size * 600 / label.size().width
        label = NSAttributedString(string: text, attributes: [
            .font: NSFont.systemFont(ofSize: fit, weight: weight), .foregroundColor: color(ink)])
    }
    label.draw(at: NSPoint(x: (640-label.size().width)/2, y: y-label.size().height/2))
}
for scale in [1,2] {
    let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: 640*scale, pixelsHigh: 360*scale,
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
        colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    bitmap.size = canvas.size
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: bitmap)!
    NSGradient(colors: [color(0xE4F9F7),color(0xF8FBFF),color(0xE8EAFF)])!.draw(in:canvas,angle:20)
    center("安装 \(appName)", y: 310, size: 25, weight: .bold, ink: 0x182553)
    center("将左侧的 \(appName) 拖到右侧的「应用程序」文件夹", y: 274, size: 15, weight: .medium, ink: 0x3F5074)
    let arrow = NSBezierPath()
    arrow.move(to: NSPoint(x:274,y:179))
    arrow.line(to: NSPoint(x:366,y:179))
    arrow.move(to: NSPoint(x:348,y:197))
    arrow.line(to: NSPoint(x:366,y:179))
    arrow.line(to: NSPoint(x:348,y:161))
    arrow.lineWidth = 7
    arrow.lineJoinStyle = .round
    arrow.lineCapStyle = .round
    color(0x455DE2).setStroke()
    arrow.stroke()
    center("复制完成后，请从「应用程序」打开 \(appName)", y: 41, size: 13, weight: .regular, ink: 0x506081)
    NSGraphicsContext.current = nil
    let file = scale == 1 ? "install.tiff" : "install@2x.tiff"
    try bitmap.tiffRepresentation!.write(to:URL(fileURLWithPath:file))
}
