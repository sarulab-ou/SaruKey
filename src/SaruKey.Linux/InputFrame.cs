using System.Buffers.Binary;
using SaruKey.Core;

namespace SaruKey.Linux;

internal readonly record struct InputFrame(int Kind, int Code = 0, int X = 0, int Y = 0, int Wheel = 0)
{
    public const int Size = 20;
    public const int AxisMaximum = 32767;
    public const int KeepAlive = 100;

    public static InputFrame FromInput(InputEvent input, ScreenRect screen) => input.Kind switch
    {
        InputKind.MouseMove => new((int)input.Kind, X: Scale(input.X, screen.Width), Y: Scale(input.Y, screen.Height)),
        InputKind.Wheel => new((int)input.Kind, input.Horizontal ? 1 : 0, Wheel: Math.Clamp(input.Wheel, -1200, 1200)),
        InputKind.KeyDown or InputKind.KeyUp or InputKind.MouseDown or InputKind.MouseUp => new((int)input.Kind, input.Code),
        InputKind.Reset => new((int)InputKind.Reset),
        _ => throw new InvalidDataException("入力の種類が不正です。")
    };

    private static int Scale(double value, int length) =>
        (int)Math.Round(Math.Clamp(value, 0, length - 1) * AxisMaximum / (length - 1));

    public void Write(Span<byte> bytes)
    {
        BinaryPrimitives.WriteInt32LittleEndian(bytes, Kind);
        BinaryPrimitives.WriteInt32LittleEndian(bytes[4..], Code);
        BinaryPrimitives.WriteInt32LittleEndian(bytes[8..], X);
        BinaryPrimitives.WriteInt32LittleEndian(bytes[12..], Y);
        BinaryPrimitives.WriteInt32LittleEndian(bytes[16..], Wheel);
    }

    public static InputFrame Read(ReadOnlySpan<byte> bytes)
    {
        var frame = new InputFrame(BinaryPrimitives.ReadInt32LittleEndian(bytes),
            BinaryPrimitives.ReadInt32LittleEndian(bytes[4..]), BinaryPrimitives.ReadInt32LittleEndian(bytes[8..]),
            BinaryPrimitives.ReadInt32LittleEndian(bytes[12..]), BinaryPrimitives.ReadInt32LittleEndian(bytes[16..]));
        bool valid = frame.Kind switch
        {
            (int)InputKind.MouseMove => frame.Code == 0 && frame.Wheel == 0 &&
                frame.X is >= 0 and <= AxisMaximum && frame.Y is >= 0 and <= AxisMaximum,
            (int)InputKind.Wheel => frame.Code is 0 or 1 && frame.X == 0 && frame.Y == 0 && frame.Wheel is >= -1200 and <= 1200,
            (int)InputKind.KeyDown or (int)InputKind.KeyUp => frame.Code is >= 0 and <= 255 && frame.X == 0 && frame.Y == 0 && frame.Wheel == 0,
            (int)InputKind.MouseDown or (int)InputKind.MouseUp => frame.Code is >= 1 and <= 5 && frame.X == 0 && frame.Y == 0 && frame.Wheel == 0,
            (int)InputKind.Reset or KeepAlive => frame.Code == 0 && frame.X == 0 && frame.Y == 0 && frame.Wheel == 0,
            _ => false
        };
        return valid ? frame : throw new InvalidDataException("入力プロセスへの要求が不正です。");
    }
}
