namespace SaruKey.Linux;

internal static class LinuxKeyMap
{
    // USB HID keyboard usages on the wire map to Linux input-event-codes.h.
    private static readonly IReadOnlyDictionary<int, uint> Keys = new Dictionary<int, uint>
    {
        [0x04] = 30, [0x05] = 48, [0x06] = 46, [0x07] = 32, [0x08] = 18, [0x09] = 33,
        [0x0a] = 34, [0x0b] = 35, [0x0c] = 23, [0x0d] = 36, [0x0e] = 37, [0x0f] = 38,
        [0x10] = 50, [0x11] = 49, [0x12] = 24, [0x13] = 25, [0x14] = 16, [0x15] = 19,
        [0x16] = 31, [0x17] = 20, [0x18] = 22, [0x19] = 47, [0x1a] = 17, [0x1b] = 45,
        [0x1c] = 21, [0x1d] = 44,
        [0x28] = 28, [0x29] = 1, [0x2a] = 14, [0x2b] = 15, [0x2c] = 57, [0x2d] = 12,
        [0x2e] = 13, [0x2f] = 26, [0x30] = 27, [0x31] = 43, [0x32] = 43, [0x33] = 39,
        [0x34] = 40, [0x35] = 41, [0x36] = 51, [0x37] = 52, [0x38] = 53, [0x39] = 58,
        [0x44] = 87, [0x45] = 88, [0x46] = 99, [0x47] = 70, [0x48] = 119, [0x49] = 110,
        [0x4a] = 102, [0x4b] = 104, [0x4c] = 111, [0x4d] = 107, [0x4e] = 109, [0x4f] = 106,
        [0x50] = 105, [0x51] = 108, [0x52] = 103, [0x53] = 69, [0x54] = 98, [0x55] = 55,
        [0x56] = 74, [0x57] = 78, [0x58] = 96, [0x59] = 79, [0x5a] = 80, [0x5b] = 81,
        [0x5c] = 75, [0x5d] = 76, [0x5e] = 77, [0x5f] = 71, [0x60] = 72, [0x61] = 73,
        [0x62] = 82, [0x63] = 83, [0x64] = 86, [0x65] = 127,
        // JIS: Ro, Hiragana/Katakana, Yen, Henkan, Muhenkan, Kana and Kanji.
        [0x87] = 89, [0x88] = 93, [0x89] = 124, [0x8a] = 92, [0x8b] = 94, [0x90] = 93, [0x91] = 85,
        [0xe0] = 29, [0xe1] = 42, [0xe2] = 56, [0xe3] = 125,
        [0xe4] = 97, [0xe5] = 54, [0xe6] = 100, [0xe7] = 126
    };

    public static uint Keyboard(int usage) => usage switch
    {
        >= 0x1e and <= 0x27 => (uint)(usage - 0x1e + 2), // 1–0
        >= 0x3a and <= 0x43 => (uint)(usage - 0x3a + 59), // F1–F10
        >= 0x68 and <= 0x73 => (uint)(usage - 0x68 + 183), // F13–F24
        _ => Keys.GetValueOrDefault(usage)
    };

    public static uint Mouse(int button) => button switch
    {
        1 => 0x110, 2 => 0x111, 3 => 0x112, 4 => 0x113, 5 => 0x114,
        _ => 0
    };
}
