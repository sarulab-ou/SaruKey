using SaruKey.Core;

int passed = 0;
void Test(string name, Action action)
{
    action(); passed++; Console.WriteLine($"PASS {name}");
}
void Assert(bool condition, string message = "Assertion failed") { if (!condition) throw new Exception(message); }
DeviceInfo Device(int slot, params ScreenRect[] screens) => new($"device-{slot}", $"PC{slot}", slot,
    new(screens.Length == 0 ? [new(0, 0, 1920, 1080)] : screens));
InputRouter Router() { var r = new InputRouter(Device(1)); r.SetDevice(Device(2)); r.SetDevice(Device(3)); r.SetDevice(Device(4)); return r; }

Test("Ctrl+Alt slot mapping returns to controller 1", () =>
{
    var r = Router(); foreach (int n in new[] { 2, 3, 4, 1 }) { Assert(r.SwitchTo(n)); Assert(r.ActiveSlot == n); }
});
Test("Unavailable destination leaves active computer unchanged", () =>
{
    var r = Router(); r.SwitchTo(2); r.RemoveDevice("device-3"); Assert(!r.SwitchTo(3)); Assert(r.ActiveSlot == 2);
});
Test("Disconnect active computer releases keys and returns locally", () =>
{
    var r = Router(); var sent = new List<(string Peer, InputEvent Input)>(); r.Send += (p, e) => sent.Add((p, e));
    r.SwitchTo(2); r.Handle(new(InputKind.KeyDown, 0xE0)); r.RemoveDevice("device-2");
    Assert(r.ActiveSlot == 1); Assert(sent.Any(e => e.Peer == "device-2" && e.Input.Kind == InputKind.Reset));
});
Test("Switch does not carry held modifiers into target", () =>
{
    var r = Router(); var sent = new List<InputEvent>(); r.Send += (_, e) => sent.Add(e);
    r.Handle(new(InputKind.KeyDown, 0xE0)); r.SwitchTo(2); r.Handle(new(InputKind.KeyUp, 0xE0));
    Assert(!sent.Any(e => e.Kind is InputKind.KeyUp or InputKind.KeyDown));
    r.Handle(new(InputKind.KeyDown, 4)); r.Handle(new(InputKind.KeyUp, 4));
    Assert(sent.Count(e => e.Kind is InputKind.KeyUp or InputKind.KeyDown) == 2);
});
Test("Mouse edge moves from PC1 to PC2", () =>
{
    var r = Router(); r.Handle(new(InputKind.MouseMove, X: 1919, Y: 500)); Assert(r.ActiveSlot == 2);
});
Test("Screen edge switching can be disabled on master and slave while manual switching remains available", () =>
{
    var r = Router(); r.SwitchAtScreenEdge = false;
    r.Handle(new(InputKind.MouseMove, X: 1919, Y: 500)); Assert(r.ActiveSlot == 1);
    Assert(r.SwitchTo(2));
    Thread.Sleep(200); // Wait for the normal post-switch edge cooldown.
    InputEvent? move = null;
    r.Send += (_, input) => { if (input.Kind == InputKind.MouseMove) move = input; };
    r.Handle(new(InputKind.MouseMove, DeltaX: -3000));
    Assert(r.ActiveSlot == 2 && move is { X: 0 }, "The remote pointer should stop at the edge.");
    r.SwitchAtScreenEdge = true;
    r.Handle(new(InputKind.MouseMove, DeltaX: -1)); Assert(r.ActiveSlot == 1);
});
Test("Dragging inhibits edge switching", () =>
{
    var r = Router(); r.Handle(new(InputKind.MouseDown, 1)); r.Handle(new(InputKind.MouseMove, X: 1919, Y: 500)); Assert(r.ActiveSlot == 1);
    r.Handle(new(InputKind.MouseUp, 1)); r.Handle(new(InputKind.MouseMove, X: 1919, Y: 500)); Assert(r.ActiveSlot == 2);
});
Test("Grid lower edge of PC1 goes to PC3", () =>
{
    var r = Router(); r.Layout = LayoutKind.Grid; r.Handle(new(InputKind.MouseMove, X: 500, Y: 1079)); Assert(r.ActiveSlot == 3);
});
Test("Negative desktop origins are preserved", () =>
{
    var desktop = new DesktopInfo([new(-1920, 0, 1920, 1080), new(0, 0, 2560, 1440, 1.5)]);
    Assert(desktop.Bounds.X == -1920 && desktop.Bounds.Width == 4480);
    Assert(InputRouter.ClampToScreens(desktop, -100, 500) == (-100, 500));
});
Test("Monitor gaps clamp to nearest actual display", () =>
{
    var desktop = new DesktopInfo([new(0, 0, 100, 100), new(200, 0, 100, 100)]);
    var point = InputRouter.ClampToScreens(desktop, 170, 20); Assert(point == (200, 20));
});
Test("Disconnected slots remain stable on reconnection", () =>
{
    var r = Router(); r.RemoveDevice("device-2"); r.SetDevice(Device(2)); Assert(r.Devices.Single(d => d.Id == "device-3").Slot == 3);
});
Console.WriteLine($"{passed} core tests passed.");
