using System.Security.Cryptography;
using System.Text;
using EZCloudMap.Core.Models;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Security.Certificates;
using Org.BouncyCastle.X509;

namespace EZCloudMap.Core.Analysis;

public enum CertificateOrigin
{
    TrustedCA,
    UnknownCA,
    SelfSigned,
    Unreadable,
}

public class CertificateDetails
{
    public CertificateOrigin Origin { get; }
    public string Subject { get; }
    public string Issuer { get; }

    public CertificateDetails(CertificateOrigin origin, string subject, string issuer)
    {
        Origin = origin;
        Subject = subject;
        Issuer = issuer;
    }
}

/// Says who issued a certificate. The issuer name inside a certificate can say anything, so only a
/// signature that checks out against a trusted CA counts. BouncyCastle also works in the browser,
/// where most of .NET's own cryptography is missing.
public class CertificateInspector
{
    private readonly List<X509Certificate> _trustedCAs;

    public CertificateInspector(List<byte[]> trustedCACertificates)
    {
        _trustedCAs = trustedCACertificates
            .Select(TryParse)
            .Where(certificate => certificate != null && IsCA(certificate))
            .Select(certificate => certificate!)
            .ToList();
    }

    public static bool IsCACertificate(byte[] certificateBytes)
    {
        X509Certificate? certificate = TryParse(certificateBytes);
        return certificate != null && IsCA(certificate);
    }

    public CertificateDetails Inspect(string? certificateBase64)
    {
        CertificateDetails unreadable = new(CertificateOrigin.Unreadable, "", "");
        X509Certificate? certificate = TryDecode(certificateBase64);
        if (certificate == null)
        {
            return unreadable;
        }
        return ReadOrDefault(
            () =>
                new CertificateDetails(
                    FindOrigin(certificate),
                    GetCommonName(certificate.SubjectDN),
                    GetCommonName(certificate.IssuerDN)
                ),
            unreadable
        );
    }

    public CertificateDetails Inspect(CloudNode credential)
    {
        bool isRedacted = Enum.TryParse(
            credential.GetSetting(SettingNames.RedactedOrigin),
            out CertificateOrigin redactedOrigin
        );
        return isRedacted
            ? new CertificateDetails(redactedOrigin, "Redacted", "Redacted")
            : Inspect(credential.GetSetting(SettingNames.Certificate));
    }

    /// The same for every certificate made for one private key, so a renewed or re-issued certificate
    /// that kept its key is recognised too. Null when the credential isn't a certificate.
    public static string? GetKeyFingerprint(CloudNode credential)
    {
        string? redactedKey = credential.GetSetting(SettingNames.RedactedKey);
        string? certificateBase64 = credential.GetSetting(SettingNames.Certificate);
        if (redactedKey != null || string.IsNullOrEmpty(certificateBase64))
        {
            return redactedKey;
        }
        byte[] keyBytes = ReadOrDefault(
            () =>
                TryDecode(certificateBase64)?.CertificateStructure.SubjectPublicKeyInfo.GetDerEncoded()
                ?? Encoding.UTF8.GetBytes(certificateBase64),
            Encoding.UTF8.GetBytes(certificateBase64)
        );
        return Convert.ToHexStringLower(SHA256.HashData(keyBytes));
    }

    private CertificateOrigin FindOrigin(X509Certificate certificate)
    {
        bool? isSelfSigned = IsSignedBy(certificate, certificate.GetPublicKey);
        // A certificate that signed itself is self-signed even if someone uploaded it as trusted.
        if (isSelfSigned == true)
        {
            return CertificateOrigin.SelfSigned;
        }
        bool isTrusted = _trustedCAs.Any(trustedCA =>
            trustedCA.SubjectDN.Equivalent(certificate.IssuerDN)
            && IsSignedBy(certificate, trustedCA.GetPublicKey) == true
        );
        if (isTrusted)
        {
            return CertificateOrigin.TrustedCA;
        }
        return isSelfSigned == null ? CertificateOrigin.Unreadable : CertificateOrigin.UnknownCA;
    }

    /// Null when the key or the signature is of a kind we can't check.
    private static bool? IsSignedBy(
        X509Certificate certificate,
        Func<AsymmetricKeyParameter> getPublicKey
    )
    {
        return ReadOrDefault<bool?>(
            () =>
            {
                try
                {
                    certificate.Verify(getPublicKey());
                    return true;
                }
                catch (Exception ex) when (ex is GeneralSecurityException or CryptoException)
                {
                    return false;
                }
            },
            null
        );
    }

    private static bool IsCA(X509Certificate certificate)
    {
        return ReadOrDefault(() => certificate.GetBasicConstraints() >= 0, false);
    }

    private static X509Certificate? TryDecode(string? certificateBase64)
    {
        if (string.IsNullOrEmpty(certificateBase64))
        {
            return null;
        }
        try
        {
            return TryParse(Convert.FromBase64String(certificateBase64));
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private static X509Certificate? TryParse(byte[] certificateBytes)
    {
        return ReadOrDefault(() => new X509CertificateParser().ReadCertificate(certificateBytes), null);
    }

    /// Anyone who owns an app can upload a certificate, and a damaged one makes BouncyCastle throw
    /// exceptions that share no base type. One bad certificate must not hide the rest of the report.
    private static TValue ReadOrDefault<TValue>(Func<TValue> read, TValue defaultValue)
    {
        try
        {
            return read();
        }
        catch (Exception)
        {
            return defaultValue;
        }
    }

    private static string GetCommonName(X509Name name)
    {
        return name.GetValueList(X509Name.CN).FirstOrDefault() ?? name.ToString();
    }
}
