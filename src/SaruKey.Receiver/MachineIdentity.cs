using Microsoft.Win32;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SaruKey.Receiver;

public static class MachineIdentity
{
    public static X509Certificate2 Load()
    {
        using var registry = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = registry.OpenSubKey(@"Software\SaruKey");
        string thumbprint = key?.GetValue("ReceiverCertificateThumbprint") as string
            ?? throw new InvalidOperationException("受信サービス証明書が未登録です。管理者としてインストーラーを再実行してください。");
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
        var certificate = found.OfType<X509Certificate2>().SingleOrDefault(c => c.HasPrivateKey && c.NotAfter.ToUniversalTime() > DateTime.UtcNow);
        if (certificate is null) throw new InvalidOperationException("受信サービス証明書または秘密鍵が利用できません。インストーラーで修復してください。");
        // HasPrivateKey only confirms metadata. Prove this restricted service token can
        // actually use the machine CSP key before reporting an initialized service.
        using var privateKey = certificate.GetRSAPrivateKey() ?? throw new CryptographicException("受信サービスのRSA秘密鍵がありません。");
        _ = privateKey.SignData(RandomNumberGenerator.GetBytes(32), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return certificate;
    }
}
