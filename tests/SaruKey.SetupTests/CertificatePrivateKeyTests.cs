using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SaruKey.Setup;

internal static class CertificatePrivateKeyTests
{
    internal static int Run()
    {
        var count = 0;
        void Check(bool condition, string message)
        {
            if (!condition) throw new Exception(message);
            Console.WriteLine("PASS setup: " + message);
            count++;
        }
        void Reject(Action action, string message)
        {
            try { action(); }
            catch (CryptographicException) { Check(true, message); return; }
            throw new Exception("Expected cryptographic rejection: " + message);
        }

        // The only persisted test resource is this unique CurrentUser CSP container.
        // No certificate store, machine key, registry or service is modified.
        var name = "SaruKey.SetupTests.Csp." + Guid.NewGuid().ToString("N");
        var rsa = new RSACryptoServiceProvider(2048, new CspParameters(24)
        {
            KeyContainerName = name,
            Flags = CspProviderFlags.NoPrompt
        }) { PersistKeyInCsp = true };
        CspParameters? persisted = null;
        try
        {
            using var certificate = CreateCertificate(rsa);
            var thumbprint = certificate.Thumbprint;
            var publicKey = certificate.PublicKey.ExportSubjectPublicKeyInfo();
            using var wrapper = certificate.GetRSAPrivateKey();
            Console.WriteLine("INFO setup: persisted CSP certificate RSA wrapper = " + wrapper?.GetType().Name);
            Check(wrapper is RSACng, "persisted CSP certificate reproduces the RSACng wrapper used by Windows");

            persisted = CertificatePrivateKey.ReadCspParameters(certificate);
            Check(persisted.ProviderType == rsa.CspKeyContainerInfo.ProviderType &&
                  persisted.ProviderName == rsa.CspKeyContainerInfo.ProviderName &&
                  persisted.KeyContainerName == name &&
                  persisted.KeyNumber == (int)rsa.CspKeyContainerInfo.KeyNumber,
                "CSP provider, container and key specification come from certificate metadata");
            Check(persisted.Flags.HasFlag(CspProviderFlags.UseExistingKey) &&
                  persisted.Flags.HasFlag(CspProviderFlags.NoPrompt),
                "reopening an existing certificate requires its existing key without prompting");
            Check(!persisted.Flags.HasFlag(CspProviderFlags.UseMachineKeyStore),
                "CurrentUser certificate metadata retains its original key scope");
            using (var reopened = new RSACryptoServiceProvider(persisted))
            {
                CertificatePrivateKey.VerifyPublicKey(certificate, reopened);
                Check(reopened.CspKeyContainerInfo.UniqueKeyContainerName == rsa.CspKeyContainerInfo.UniqueKeyContainerName,
                    "CNG-wrapped certificate reopens the original CSP container");
                Check(publicKey.AsSpan().SequenceEqual(reopened.ExportSubjectPublicKeyInfo()) &&
                      certificate.Thumbprint == thumbprint,
                    "reopening preserves the receiver public key and certificate fingerprint");
            }

            Reject(() => { using var unexpected = CertificatePrivateKey.OpenMachineCsp(certificate); },
                "machine-key opener rejects a CurrentUser certificate before changing scope");
            using (var differentKey = RSA.Create(2048))
                Reject(() => CertificatePrivateKey.VerifyPublicKey(certificate, differentKey),
                    "a different private key cannot replace the certificate identity");

            var missing = new CspParameters(persisted.ProviderType, persisted.ProviderName,
                "SaruKey.SetupTests.Missing." + Guid.NewGuid().ToString("N"))
            {
                KeyNumber = persisted.KeyNumber,
                Flags = persisted.Flags
            };
            Reject(() => OpenPublicKey(missing), "missing existing CSP container is rejected instead of regenerated");
            Reject(() => OpenPublicKey(missing), "failed reopen leaves the missing CSP container absent");

            using (var publicOnly = X509CertificateLoader.LoadCertificate(certificate.RawData))
                Reject(() => CertificatePrivateKey.ReadCspParameters(publicOnly),
                    "certificate without persisted key provider metadata is rejected");

            using (var ephemeralKey = new RSACng(2048))
            using (var ephemeralCertificate = CreateCertificate(ephemeralKey))
                Reject(() => CertificatePrivateKey.ReadCspParameters(ephemeralCertificate),
                    "ephemeral CNG private key is not treated as a persisted CSP key");

            // Exercise KSP metadata without creating a persisted CNG container. This
            // property belongs only to this in-memory certificate context.
            using (var cngMetadata = X509CertificateLoader.LoadCertificate(certificate.RawData))
            {
                SetProviderMetadata(cngMetadata, new KeyProviderInfo
                {
                    Container = "SaruKey.SetupTests.Cng." + Guid.NewGuid().ToString("N"),
                    Provider = "Microsoft Software Key Storage Provider",
                    ProviderType = 0,
                    KeySpec = 0
                });
                Reject(() => CertificatePrivateKey.ReadCspParameters(cngMetadata),
                    "CNG provider metadata is rejected instead of opened as a legacy CSP container");
            }

            // Reading synthetic machine metadata must retain its scope, but this test
            // never attempts to open or create a machine container.
            using (var machineMetadata = X509CertificateLoader.LoadCertificate(certificate.RawData))
            {
                SetProviderMetadata(machineMetadata, new KeyProviderInfo
                {
                    Container = name,
                    Provider = persisted.ProviderName!,
                    ProviderType = (uint)persisted.ProviderType,
                    KeySpec = (uint)persisted.KeyNumber,
                    Flags = 0x20
                });
                var machine = CertificatePrivateKey.ReadCspParameters(machineMetadata);
                Check(machine.Flags.HasFlag(CspProviderFlags.UseMachineKeyStore) &&
                      machine.Flags.HasFlag(CspProviderFlags.UseExistingKey) &&
                      machine.Flags.HasFlag(CspProviderFlags.NoPrompt),
                    "machine metadata retains machine scope and existing-key-only flags without opening a machine key");
            }
        }
        finally
        {
            rsa.PersistKeyInCsp = false;
            rsa.Dispose();
        }
        if (persisted is not null)
            Reject(() => OpenPublicKey(persisted), "the isolated CurrentUser CSP fixture is removed after use");
        return count;
    }

    private static X509Certificate2 CreateCertificate(RSA rsa)
    {
        var request = new CertificateRequest("CN=SaruKey isolated setup test", rsa,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
    }

    private static void OpenPublicKey(CspParameters parameters)
    {
        using var rsa = new RSACryptoServiceProvider(parameters);
        _ = rsa.ExportSubjectPublicKeyInfo();
    }

    private static void SetProviderMetadata(X509Certificate2 certificate, KeyProviderInfo info)
    {
        if (!CertSetCertificateContextProperty(certificate.Handle, 2, 0, ref info))
            throw new CryptographicException(Marshal.GetLastWin32Error());
        GC.KeepAlive(certificate);
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct KeyProviderInfo
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string Container;
        [MarshalAs(UnmanagedType.LPWStr)] public string Provider;
        public uint ProviderType, Flags, ParameterCount;
        public nint Parameters;
        public uint KeySpec;
    }

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CertSetCertificateContextProperty(nint certificate, uint property, uint flags, ref KeyProviderInfo info);
}
