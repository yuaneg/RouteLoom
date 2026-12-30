// Regenerate the checked-in Windows resource from this directory in Windows PowerShell:
// Add-Type -Path .\Icon.cs -ReferencedAssemblies System.Drawing
// [RouteLoomIcon]::Write((Join-Path $PWD 'RouteLoom.ico'))
using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;

public static class RouteLoomIcon {
    // Notification area, caption, taskbar and Explorer at common Windows DPIs.
    static readonly int[] Sizes = { 16, 20, 24, 28, 32, 36, 40, 44, 48, 56, 60, 64, 72, 80, 96, 128, 256 };
    static readonly Color Navy = Color.FromArgb(7, 14, 49);

    // Use the two crossing paths from RouteLoom's mark. At tray sizes, align
    // the four nodes to the pixel grid and leave a clear gap at the crossing.
    static void Route(Graphics g, float size, Color color, bool ascending) {
        float x = size <= 32 ? (float)Math.Round(size * 0.31) / 2 : size * 0.18f;
        float y = size <= 32 ? (float)Math.Round(size * 0.55) / 2 : size * 0.285f;
        float radius = size * (size <= 24 ? 0.098f : 0.089f);
        float hole = size * 0.036f;
        float width = size * (size <= 24 ? 0.134f : 0.118f);
        if (ascending)
            y = size - y;
        using (var path = new GraphicsPath())
        using (var outline = new Pen(Navy, width * 1.52f))
        using (var line = new Pen(color, width))
        using (var fill = new SolidBrush(color))
        using (var center = new SolidBrush(Navy)) {
            path.AddLine(x, y, size * 0.27f, y);
            path.AddBezier(size * 0.27f, y, size * 0.45f, y,
                           size * 0.55f, size - y, size * 0.73f, size - y);
            path.AddLine(size * 0.73f, size - y, size - x, size - y);
            g.DrawPath(outline, path);
            g.DrawPath(line, path);
            foreach (var p in new[] { new PointF(x, y), new PointF(size - x, size - y) }) {
                g.FillEllipse(fill, p.X - radius, p.Y - radius, 2 * radius, 2 * radius);
                g.FillEllipse(center, p.X - hole, p.Y - hole, 2 * hole, 2 * hole);
            }
        }
    }

    static byte[] Frame(int pixels) {
        const int scale = 8;
        using (var canvas = new Bitmap(pixels * scale, pixels * scale))
        using (var image = new Bitmap(pixels, pixels))
        using (var png = new MemoryStream()) {
            // Fill the small Windows slot without a transparent shadow gutter.
            float margin = pixels <= 32 ? 0 : (float)Math.Round(pixels / 36.0);
            float side = pixels - margin * 2;
            float d = side * 0.46f;
            using (var g = Graphics.FromImage(canvas))
            using (var tile = new GraphicsPath())
            using (var gradient = new LinearGradientBrush(new RectangleF(0, 0, side, side),
                         Color.FromArgb(44, 60, 144), Navy, 65))
            using (var edge = new Pen(Color.FromArgb(60, Color.White), Math.Max(0.85f, side / 160))) {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.ScaleTransform(scale, scale);
                g.TranslateTransform(margin, margin);
                tile.AddArc(0, 0, d, d, 180, 90);
                tile.AddArc(side - d, 0, d, d, 270, 90);
                tile.AddArc(side - d, side - d, d, d, 0, 90);
                tile.AddArc(0, side - d, d, d, 90, 90);
                tile.CloseFigure();
                g.FillPath(gradient, tile);
                edge.Alignment = PenAlignment.Inset;
                g.DrawPath(edge, tile);
                Route(g, side, Color.FromArgb(150, 150, 255), false);
                Route(g, side, Color.FromArgb(56, 245, 212), true);
            }
            using (var g = Graphics.FromImage(image))
            using (var attrs = new ImageAttributes()) {
                attrs.SetWrapMode(WrapMode.TileFlipXY);
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.PixelOffsetMode = PixelOffsetMode.Half;
                g.DrawImage(canvas, new Rectangle(0, 0, pixels, pixels), 0, 0,
                            canvas.Width, canvas.Height, GraphicsUnit.Pixel, attrs);
            }
            image.Save(png, ImageFormat.Png);
            return png.ToArray();
        }
    }

    public static void Write(string file) {
        var frames = Array.ConvertAll(Sizes, Frame);
        using (var writer = new BinaryWriter(File.Create(file))) {
            writer.Write((ushort)0);
            writer.Write((ushort)1);
            writer.Write((ushort)Sizes.Length);
            int offset = 6 + Sizes.Length * 16;
            for (int i = 0; i < Sizes.Length; ++i) {
                byte n = (byte)(Sizes[i] % 256); // ICO encodes 256 as 0.
                writer.Write(n);
                writer.Write(n);
                writer.Write((ushort)0);
                writer.Write((ushort)1);
                writer.Write((ushort)32);
                writer.Write(frames[i].Length);
                writer.Write(offset);
                offset += frames[i].Length;
            }
            foreach (var frame in frames)
                writer.Write(frame);
        }
    }
}
