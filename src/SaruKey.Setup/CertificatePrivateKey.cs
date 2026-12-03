using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SaruKey.Setup;

/// <summary>Find the persisted CSP container from certificate metadata, not the RSA wrapper type.</summary>
internal static class CertificatePrivateKey
{
    internal static RSACryptoServiceProvider OpenMachineCsp(X509Certificate2 certificate)
    {
        var parameters = ReadCspParameters(certificate);
        if (!parameters.Flags.HasFlag(CspProviderFlags.UseMachineKeyStore))
            throw new CryptographicException("The receiver certificate must reference a machine private key.");
        var rsa = new RSACryptoServiceProvider(parameters);
        try
        {
            if (!rsa.CspKeyContainerInfo.MachineKeyStore || rsa.CspKeyContainerInfo.HardwareDevice)
                throw new CryptographicException("The receiver certificate must reference a persisted software machine key.");
            VerifyPublicKey(certificate, rsa);
            return rsa;
        }
        catch { rsa.Dispose(); throw; }
    }

    internal static CspParameters ReadCspParameters(X509Certificate2 certificate)
    {
        // GetRSAPrivateKey may return RSACng even for a persisted legacy CSP key.
        // CERT_KEY_PROV_INFO retains the actual provider, container and key scope.
        const uint property = 2; // CERT_KEY_PROV_INFO_PROP_ID
        uint size = 0;
        if (!CertGetCertificateContextProperty(certificate.Handle, property, 0, ref size))
            throw new CryptographicException("The receiver certificate has no persisted key provider information.");
        if (size < Marshal.SizeOf<KeyProviderInfo>() || size > 65536)
            throw new CryptographicException("Invalid receiver key provider information.");
        var memory = Marshal.AllocHGlobal(checked((int)size));
        try
        {
            uint available = size;
            if (!CertGetCertificateContextProperty(certificate.Handle, property, memory, ref available) ||
                available < Marshal.SizeOf<KeyProviderInfo>() || available > size)
                throw new CryptographicException("Cannot read receiver key provider information.");
            var info = Marshal.PtrToStructure<KeyProviderInfo>(memory);
            if (info.ProviderType == 0 || info.ProviderType > int.MaxValue || info.KeySpec is not (1 or 2))
                throw new CryptographicException("The receiver certificate does not reference a supported persisted CSP key. Its identity has been retained.");
            string ReadString(nint pointer)
            {
                long offset = pointer.ToInt64() - memory.ToInt64();
                if (offset < Marshal.SizeOf<KeyProviderInfo>() || offset >= available || (offset & 1) != 0)
                    throw new CryptographicException("Invalid receiver key provider string.");
                int limit = checked((int)((available - offset) / 2));
                for (int length = 0; length < limit; length++)
                    if (Marshal.ReadInt16(pointer, length * 2) == 0)
                    {
                        if (length == 0) break;
                        return Marshal.PtrToStringUni(pointer, length)!;
                    }
                throw new CryptographicException("Invalid receiver key provider string.");
            }
            return new CspParameters((int)info.ProviderType, ReadString(info.Provider), ReadString(info.Container))
            {
                KeyNumber = (int)info.KeySpec,
                // Never generate a replacement key when an existing container is missing.
                Flags = CspProviderFlags.UseExistingKey | CspProviderFlags.NoPrompt |
                    ((info.Flags & 0x20) != 0 ? CspProviderFlags.UseMachineKeyStore : CspProviderFlags.NoFlags)
            };
        }
        finally { Marshal.FreeHGlobal(memory); GC.KeepAlive(certificate); }
    }

    internal static void VerifyPublicKey(X509Certificate2 certificate, RSA privateKey)
    {
        using var publicKey = certificate.GetRSAPublicKey()
            ?? throw new CryptographicException("The receiver certificate is not RSA.");
        if (!publicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(privateKey.ExportSubjectPublicKeyInfo()))
            throw new CryptographicException("The persisted receiver key does not match its certificate. Its identity has been retained.");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct KeyProviderInfo
    {
        public nint Container, Provider;
        public uint ProviderType, Flags, ParameterCount;
        public nint Parameters;
        public uint KeySpec;
    }

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CertGetCertificateContextProperty(nint certificate, uint property, nint data, ref uint size);
}
