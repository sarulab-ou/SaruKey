using System.Text.Json;
using SaruKey.App;
using SaruKey.Core;
using SaruKey.Core.Networking;

internal static class SettingsStoreTests
{
    internal static int Run()
    {
        var directory = Path.Combine(Path.GetTempPath(), "SaruKey.SettingsTests-" + Guid.NewGuid().ToString("N"));
        int checks = 0;
        void Check(bool condition, string name)
        {
            if (!condition) throw new Exception("FAIL: " + name);
            checks++;
        }
        try
        {
            var store = new SettingsStore(directory);
            var fresh = store.Load();
            Check(fresh.SharedKey.Length == 12 && SharedConnectionKey.Normalize(fresh.SharedKey) == fresh.SharedKey,
                "fresh controller settings have a generated key");
            var file = Path.Combine(directory, "settings.json");
            var legacy = new AppSettings();
            store.Save(legacy);
            Check(store.Load().SharedKey == "", "existing manual connection keeps its empty key");
            File.WriteAllText(file, JsonSerializer.Serialize(legacy).Replace("\"SharedKey\":\"\",", ""));
            Check(store.Load().SharedKey == "", "pre-key settings are not silently migrated");

            var first = Guid.NewGuid().ToString("N"); var second = Guid.NewGuid().ToString("N");
            AppSettings Valid() => new()
            {
                SharedKey = fresh.SharedKey,
                TrustedDevices = [new(first, "first", new string('A', 64)), new(second, "second", new string('B', 64))],
                SlotAssignments = new() { [first] = 2, [second] = 3 }
            };
            store.Save(Valid());
            Check(store.Load().SlotAssignments[first] == 2, "saved key and trusted slot mapping survive reload");
            var custom = Valid(); custom.SharedKey = "Study123"; store.Save(custom);
            Check(store.Load().SharedKey == custom.SharedKey && store.Load().SlotAssignments[first] == 2,
                "self-chosen key retains case and trust after reload");
            var oldKey = Valid(); oldKey.SharedKey = "00112233-44556677-8899aabb-ccddeeff"; store.Save(oldKey);
            Check(store.Load().SharedKey == "00112233445566778899AABBCCDDEEFF" && store.Load().SlotAssignments[first] == 2,
                "existing hexadecimal key is retained without regeneration");
            void Reject(Action<AppSettings> damage, string name)
            {
                var settings = Valid(); damage(settings); store.Save(settings);
                var before = File.ReadAllText(file);
                bool rejected = false;
                try { store.Load(); } catch (InvalidDataException) { rejected = true; }
                Check(rejected && File.ReadAllText(file) == before, name + " is rejected without overwriting the file");
            }
            Reject(s => s.SharedKey = "short-password", "invalid shared key");
            Reject(s => s.SlotAssignments[first] = 0, "out-of-range slot");
            Reject(s => s.SlotAssignments[second] = 2, "duplicate slot");
            Reject(s => s.SlotAssignments[Guid.NewGuid().ToString("N")] = 4, "orphan slot reservation");
            Reject(s => s.TrustedDevices.Add(s.TrustedDevices[0]), "duplicate trusted identity");
            Reject(s => s.TrustedDevices[0] = new(first, "first", "broken"), "invalid certificate fingerprint");
            return checks;
        }
        finally { if (Directory.Exists(directory)) Directory.Delete(directory, true); }
    }
}
