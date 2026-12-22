import AppKit
for size in [16,32,128,256,512] {
 for scale in [1,2] {
 let n=size*scale
 let rep=NSBitmapImageRep(bitmapDataPlanes:nil,pixelsWide:n,pixelsHigh:n,bitsPerSample:8,samplesPerPixel:4,hasAlpha:true,isPlanar:false,colorSpaceName:.deviceRGB,bytesPerRow:0,bitsPerPixel:0)!
 NSGraphicsContext.current=NSGraphicsContext(bitmapImageRep:rep)
 let ctx=NSGraphicsContext.current!.cgContext
 ctx.scaleBy(x:CGFloat(n)/1024,y:CGFloat(n)/1024)
 let box=NSBezierPath(roundedRect:NSRect(x:96,y:96,width:832,height:832),xRadius:190,yRadius:190)
 ctx.saveGState()
 ctx.setShadow(offset:CGSize(width:0,height:-18),blur:32,color:NSColor.black.withAlphaComponent(0.28).cgColor)
 NSColor.systemBlue.setFill();box.fill()
 ctx.restoreGState()
 let deep=NSColor(srgbRed:0.025,green:0.055,blue:0.19,alpha:1)
 NSGradient(colors:[NSColor(srgbRed:0.17,green:0.23,blue:0.55,alpha:1),deep])!.draw(in:box,angle:-65)
 NSColor.white.withAlphaComponent(0.18).setStroke()
 box.lineWidth=5;box.stroke()
 func route(_ y:CGFloat,_ end:CGFloat,_ color:NSColor){
    let path=NSBezierPath()
    path.move(to:NSPoint(x:258,y:y))
    path.line(to:NSPoint(x:327,y:y))
    path.curve(to:NSPoint(x:697,y:end),controlPoint1:NSPoint(x:475,y:y),controlPoint2:NSPoint(x:549,y:end))
    path.line(to:NSPoint(x:766,y:end))
    path.lineCapStyle = .round
    deep.setStroke();path.lineWidth=141;path.stroke()
    color.setStroke();path.lineWidth=92;path.stroke()
    for (x,h) in [(258,y),(766,end)] {
       let dot=NSBezierPath(ovalIn:NSRect(x:CGFloat(x)-70,y:h-70,width:140,height:140))
       color.setFill();dot.fill()
       deep.setFill();NSBezierPath(ovalIn:NSRect(x:CGFloat(x)-27,y:h-27,width:54,height:54)).fill()
    }
 }
 route(683,341,NSColor(srgbRed:0.55,green:0.55,blue:1,alpha:1))
 route(341,683,NSColor(srgbRed:0.22,green:0.96,blue:0.83,alpha:1))
 let suffix=scale==2 ? "@2x":""
 try rep.representation(using:.png,properties:[:])!.write(to:URL(fileURLWithPath:"target/App.iconset/icon_\(size)x\(size)\(suffix).png"))
 }
}
