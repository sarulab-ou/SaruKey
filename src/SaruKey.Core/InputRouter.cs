namespace SaruKey.Core;

/// <summary>Pure routing state; all coordinates are physical pixels in the target desktop.</summary>
public sealed class InputRouter
{
    private readonly Dictionary<int, DeviceInfo> devices = [];
    private readonly HashSet<int> buttons = [];
    private readonly HashSet<int> keys = [];
    private readonly HashSet<int> blockedKeys = [];
    private DateTime edgeCooldown;
    private double x, y;
    public LayoutKind Layout { get; set; }
    public bool SwitchAtScreenEdge { get; set; } = true;
    public int ActiveSlot { get; private set; } = 1;
    public IReadOnlyCollection<DeviceInfo> Devices => devices.Values;
    public event Action<int>? ActiveChanged;
    public event Action<string>? Notice;
    public event Action<string, InputEvent>? Send;
    public event Action<InputEvent>? LocalInject;

    public InputRouter(DeviceInfo local) { devices[1] = local with { Slot = 1 }; }
    public void SetDevice(DeviceInfo device) => devices[device.Slot] = device;
    public void RemoveDevice(string id)
    {
        var pair = devices.FirstOrDefault(p => p.Value.Id == id && p.Key != 1);
        if (pair.Value == null) return;
        if (ActiveSlot == pair.Key) SwitchTo(1);
        devices.Remove(pair.Key);
    }
    public void ReturnLocal() => SwitchTo(1);
    public bool SwitchTo(int slot)
    {
        if (!devices.TryGetValue(slot, out var target)) { Notice?.Invoke($"PC {slot} は接続されていません。"); return false; }
        if (slot == ActiveSlot) return true;
        var old = devices[ActiveSlot];
        if (ActiveSlot != 1) Send?.Invoke(old.Id, new(InputKind.Reset));
        // Do not carry held modifiers or buttons across computers. Their subsequent keyup is suppressed.
        foreach (var key in keys) blockedKeys.Add(key);
        keys.Clear(); buttons.Clear();
        ActiveSlot = slot;
        var b = target.Desktop.Bounds;
        x = b.X + b.Width / 2.0; y = b.Y + b.Height / 2.0;
        edgeCooldown = DateTime.UtcNow.AddMilliseconds(180);
        ActiveChanged?.Invoke(slot);
        EmitPointer();
        return true;
    }
    public void Handle(InputEvent input)
    {
        if (input.Kind == InputKind.Reset)
        {
            foreach (var key in keys) blockedKeys.Add(key);
            keys.Clear(); buttons.Clear();
            if (ActiveSlot != 1) Send?.Invoke(devices[ActiveSlot].Id, input);
            return;
        }
        if (input.Kind == InputKind.KeyUp && blockedKeys.Remove(input.Code)) return;
        if (input.Kind == InputKind.KeyDown && blockedKeys.Contains(input.Code)) return;
        if (input.Kind == InputKind.KeyDown) keys.Add(input.Code);
        if (input.Kind == InputKind.KeyUp) keys.Remove(input.Code);
        if (input.Kind == InputKind.MouseDown) buttons.Add(input.Code);
        if (input.Kind == InputKind.MouseUp) buttons.Remove(input.Code);
        if (input.Kind != InputKind.MouseMove)
        {
            if (ActiveSlot != 1) Send?.Invoke(devices[ActiveSlot].Id, input);
            return;
        }
        if (ActiveSlot == 1) { x = input.X; y = input.Y; }
        else { x += input.DeltaX; y += input.DeltaY; }
        var desktop = devices[ActiveSlot].Desktop;
        var bounds = desktop.Bounds;
        int dx = x <= bounds.X ? -1 : x >= bounds.Right - 1 ? 1 : 0;
        int dy = y <= bounds.Y ? -1 : y >= bounds.Bottom - 1 ? 1 : 0;
        if (SwitchAtScreenEdge && buttons.Count == 0 && DateTime.UtcNow >= edgeCooldown && (dx != 0 || dy != 0))
        {
            var slot = Neighbor(ActiveSlot, dx, dy);
            if (slot != 0 && devices.TryGetValue(slot, out var next))
            {
                var fx = Math.Clamp((x - bounds.X) / Math.Max(1, bounds.Width - 1), 0, 1);
                var fy = Math.Clamp((y - bounds.Y) / Math.Max(1, bounds.Height - 1), 0, 1);
                if (SwitchTo(slot))
                {
                    var n = next.Desktop.Bounds;
                    x = dx > 0 ? n.X + 2 : dx < 0 ? n.Right - 3 : n.X + fx * (n.Width - 1);
                    y = dy > 0 ? n.Y + 2 : dy < 0 ? n.Bottom - 3 : n.Y + fy * (n.Height - 1);
                    EmitPointer();
                    return;
                }
            }
        }
        (x, y) = ClampToScreens(desktop, x, y);
        if (ActiveSlot != 1) EmitPointer();
    }
    private int Neighbor(int slot, int dx, int dy)
    {
        if (Layout == LayoutKind.Row) return dx == 0 ? 0 : slot + dx is >= 1 and <= 4 ? slot + dx : 0;
        int col = (slot - 1) % 2, row = (slot - 1) / 2;
        // At a corner prefer the horizontal neighbor, and do not wrap rows.
        if (dx != 0 && col + dx is >= 0 and <= 1) return row * 2 + col + dx + 1;
        if (dy != 0 && row + dy is >= 0 and <= 1) return (row + dy) * 2 + col + 1;
        return 0;
    }
    public static (double X, double Y) ClampToScreens(DesktopInfo desktop, double px, double py)
    {
        if (desktop.Screens.Any(s => s.Contains(px, py))) return (px, py);
        var candidates = desktop.Screens.Length == 0 ? [desktop.Bounds] : desktop.Screens;
        return candidates.Select(s => (X: Math.Clamp(px, s.X, s.Right - 1), Y: Math.Clamp(py, s.Y, s.Bottom - 1)))
            .MinBy(p => Math.Pow(p.X - px, 2) + Math.Pow(p.Y - py, 2));
    }
    private void EmitPointer()
    {
        (x, y) = ClampToScreens(devices[ActiveSlot].Desktop, x, y);
        var move = new InputEvent(InputKind.MouseMove, X: x, Y: y);
        if (ActiveSlot == 1) LocalInject?.Invoke(move); else Send?.Invoke(devices[ActiveSlot].Id, move);
    }
}
