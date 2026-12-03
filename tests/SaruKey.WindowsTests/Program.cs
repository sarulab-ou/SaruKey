using SaruKey.Core;
using SaruKey.Windows;

var checks = 0;
void Check(bool condition, string name)
{
    if (!condition) throw new Exception("FAIL: " + name);
    checks++;
}

var cases = new (int Scan, bool Extended, int VirtualKey, int Usage)[]
{
    (0x1e, false, 0x41, 0x04), // A physical key.
    (0x02, false, 0x31, 0x1e), // Main-row 1.
    (0x4f, false, 0x61, 0x59), // Keypad 1 (not End).
    (0x4f, true, 0x23, 0x4d),  // End (not keypad 1).
    (0x1d, false, 0xa2, 0xe0), (0x1d, true, 0xa3, 0xe4),
    (0x38, false, 0xa4, 0xe2), (0x38, true, 0xa5, 0xe6),
    (0x1c, false, 0x0d, 0x28), (0x1c, true, 0x0d, 0x58),
    (0x35, false, 0xbf, 0x38), (0x35, true, 0x6f, 0x54),
    (0x73, false, 0xe2, 0x87), (0x70, false, 0x15, 0x88),
    (0x7d, false, 0xdc, 0x89), (0x79, false, 0x1c, 0x8a), (0x7b, false, 0x1d, 0x8b),
    (0x45, false, 0x13, 0x48), // Pause, not NumLock.
    (0x45, false, 0x90, 0x53), // NumLock.
    (0x37, true, 0x2c, 0x46), // PrintScreen.
    (0x5b, true, 0x5b, 0xe3), (0x5c, true, 0x5c, 0xe7)
};
foreach (var c in cases)
{
    Check(KeyMap.ToUsage(c.Scan, c.Extended, c.VirtualKey) == c.Usage, "physical key mapping " + c.Usage);
    Check(KeyMap.TryToScan(c.Usage, out var scan, out var extended, out var vk), "known HID usage");
    Check(c.Usage == 0x48 ? vk == 0x13 : scan == c.Scan && extended == c.Extended, "physical key round trip");
}
Check(KeyMap.ToUsage(0xff, false, 0xff) == 0, "unknown key is not sent as a Windows VK value");
Check(!KeyMap.TryToScan(999999, out _, out _, out _), "invalid wire usage rejected");
IReadOnlySet<int> leftModifiers = new HashSet<int> { 0xe0, 0xe2 };
IReadOnlySet<int> rightModifiers = new HashSet<int> { 0xe4, 0xe6 };
for (var slot = 1; slot <= 4; slot++)
{
    Check(KeyMap.GetSwitchSlot(0x1d + slot, leftModifiers) == slot, $"Ctrl+Alt+{slot}");
    Check(KeyMap.GetSwitchSlot(0x58 + slot, leftModifiers) == slot, $"Ctrl+Alt+keypad {slot}");
    Check(KeyMap.GetSwitchSlot(0x1d + slot, rightModifiers) == slot, $"right Ctrl+Alt+{slot}");
}
Check(KeyMap.GetSwitchSlot(0x1e, new HashSet<int> {0xe0}) == 0, "Ctrl alone is not a shortcut");
Check(KeyMap.GetSwitchSlot(0x1e, new HashSet<int> {0xe2}) == 0, "Alt alone is not a shortcut");
Check(KeyMap.GetSwitchSlot(0x1e, new HashSet<int> {0xe0,0xe2,0xe1}) == 0, "extra Shift does not change targets");
Check(KeyMap.GetSwitchSlot(0x1e, new HashSet<int> {0xe0,0xe2,0xe7}) == 0, "extra Windows key does not change targets");
Check(KeyMap.GetSwitchSlot(0x22, leftModifiers) == 0, "Ctrl+Alt+5 is not consumed");
Check(KeyMap.IsSecureAttentionShortcut(0x4d, leftModifiers), "Ctrl+Alt+End requests remote SAS");
Check(KeyMap.IsSecureAttentionShortcut(0x4d, rightModifiers), "right Ctrl+Alt+End requests remote SAS");
Check(!KeyMap.IsSecureAttentionShortcut(0x59, leftModifiers), "keypad1 is not remote SAS");
Check(!KeyMap.IsSecureAttentionShortcut(0x4d, new HashSet<int>{0xe0}), "End requires both modifiers");
Check(!KeyMap.IsSecureAttentionShortcut(0x4d, new HashSet<int>{0xe0,0xe2,0xe1}), "extra Shift prevents SAS");
Check(KeyMap.GetSwitchSlot(KeyMap.ToUsage(0x4f,false,0x23),leftModifiers) == 1, "keypad 1 works with NumLock off");
var firstDesktop = new DesktopInfo([new(-1920, 0, 1920, 1080, 1), new(0, 0, 2560, 1440, 1.5)]);
Check(WindowsInputBackend.SameDesktopGeometry(firstDesktop, new DesktopInfo(firstDesktop.Screens.Reverse().ToArray())), "monitor enumeration order is not a geometry change");
Check(!WindowsInputBackend.SameDesktopGeometry(firstDesktop, new DesktopInfo([new(0, 0, 2560, 1440, 1.5)])), "monitor removal changes geometry");
Check(!WindowsInputBackend.SameDesktopGeometry(firstDesktop, new DesktopInfo([new(-1920, 0, 1920, 1080, 1), new(0, 0, 2560, 1440, 2)])), "DPI change invalidates geometry");
Check(!WindowsInputBackend.SameDesktopGeometry(firstDesktop, new DesktopInfo([new(-1920, 0, 1920, 1080, 1), new(0, 0, 1920, 1080, 1.5)])), "resolution change invalidates geometry");
Check(!WindowsInputBackend.SameDesktopGeometry(firstDesktop, new DesktopInfo([new(-1920, -200, 1920, 1080, 1), new(0, 0, 2560, 1440, 1.5)])), "monitor rearrangement invalidates geometry");

using (var backend = new WindowsInputBackend())
{
    Check(backend.Desktop.Screens.Length > 0, "screen discovery");
    Check(backend.Desktop.Screens.All(s => s.Width > 0 && s.Height > 0 && s.Scale > 0), "physical screen sizes and DPI");
    backend.Start(false);
    backend.ReleaseAll(); // No keys have been injected; never types into the user's desktop.
    backend.SetRemoteCapture(false);
}
using (var clipboard = new WindowsClipboardBackend())
{
    clipboard.Start(); // Read-only listener; no clipboard content is changed by this test.
    try
    {
        await clipboard.SetAsync(new ClipboardContent(ClipboardKind.Text, Text: new string('x', WindowsClipboardBackend.MaximumTextCharacters + 1)));
        throw new Exception("FAIL: oversized text was accepted");
    }
    catch (ArgumentException) { checks++; }
    try
    {
        await clipboard.SetAsync(new ClipboardContent(ClipboardKind.File, FilePath: "C:\\SaruKey-no-such-file-81eb1900.tmp"));
        throw new Exception("FAIL: nonexistent file was accepted");
    }
    catch (IOException) { checks++; }
}
using (var controller = new WindowsInputBackend())
{
    controller.Start(true); // Install and remove the real hooks, without injecting or suppressing input.
    controller.SetRemoteCapture(false);
    checks++;
}
checks += InstalledApplicationTests.Run();
checks += SettingsStoreTests.Run();
Console.WriteLine($"PASS: {checks} Windows backend checks (no injected input or clipboard modifications).");
