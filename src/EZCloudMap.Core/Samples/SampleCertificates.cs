using EZCloudMap.Core.Models;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace EZCloudMap.Core.Samples;

/// Makes throwaway certificates for the sample tenant. The private keys are never kept.
public class SampleCertificates
{
    private const string SignatureAlgorithm = "SHA384withECDSA";
    private readonly SecureRandom _random = new();
    private readonly DateTime _startsOn;
    private readonly AsymmetricCipherKeyPair _issuingKeys;

    public byte[] TrustedCA { get; }
    private const string TrustedCAName = "CN=Fabrikam Issuing CA 2";

    public SampleCertificates(DateTimeOffset startsOn)
    {
        _startsOn = startsOn.UtcDateTime;
        _issuingKeys = MakeKeys();
        TrustedCA = Make(TrustedCAName, "CN=Fabrikam Root CA", _issuingKeys.Public, MakeKeys().Private, true);
    }

    public string MakeFromTrustedCA(string appName)
    {
        return Convert.ToBase64String(
            Make($"CN={appName}", TrustedCAName, MakeKeys().Public, _issuingKeys.Private, false)
        );
    }

    /// Claims the trusted CA's name, but another key signed it.
    public string MakeFromUnknownCA(string appName, string issuerName)
    {
        return Convert.ToBase64String(
            Make($"CN={appName}", issuerName, MakeKeys().Public, MakeKeys().Private, false)
        );
    }

    public string MakeSelfSigned(string appName)
    {
        AsymmetricCipherKeyPair ownKeys = MakeKeys();
        return Convert.ToBase64String(
            Make($"CN={appName}", $"CN={appName}", ownKeys.Public, ownKeys.Private, false)
        );
    }

    /// Two different certificates for one private key, like a renewal that kept its key.
    public List<string> MakePairWithOneKey(string firstName, string secondName)
    {
        AsymmetricCipherKeyPair sharedKeys = MakeKeys();
        return new List<string> { firstName, secondName }
            .Select(name =>
                Convert.ToBase64String(
                    Make($"CN={name}", $"CN={name}", sharedKeys.Public, sharedKeys.Private, false)
                )
            )
            .ToList();
    }

    private AsymmetricCipherKeyPair MakeKeys()
    {
        IAsymmetricCipherKeyPairGenerator generator = GeneratorUtilities.GetKeyPairGenerator("EC");
        generator.Init(new KeyGenerationParameters(_random, 384));
        return generator.GenerateKeyPair();
    }

    private byte[] Make(
        string subject,
        string issuer,
        AsymmetricKeyParameter subjectKey,
        AsymmetricKeyParameter signingKey,
        bool isCA
    )
    {
        X509V3CertificateGenerator generator = new();
        generator.SetSerialNumber(new BigInteger(120, _random).Add(BigInteger.One));
        generator.SetSubjectDN(new X509Name(subject));
        generator.SetIssuerDN(new X509Name(issuer));
        generator.SetNotBefore(_startsOn);
        generator.SetNotAfter(_startsOn.AddYears(isCA ? 5 : 1));
        generator.SetPublicKey(subjectKey);
        generator.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(isCA));
        return generator
            .Generate(new Asn1SignatureFactory(SignatureAlgorithm, signingKey, _random))
            .GetEncoded();
    }
}
