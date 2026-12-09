#if NETFRAMEWORK
// Test-only: the subset of the NSec.Cryptography API that the tests use to create Ed25519 test keys and signatures
// (Fido2Tests.cs, AuthenticatorResponse.cs), on BouncyCastle.Cryptography, because NSec has only a net8.0 asset. It lets
// those test sources compile unchanged on net472. It signs only: verification under test is always the library's.
// BouncyCastle derives the same public key and signature as NSec for the same 32-byte seed (RawPrivateKey).
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace NSec.Cryptography
{
    internal enum KeyBlobFormat
    {
        RawPrivateKey,
        RawPublicKey,
    }

    [Flags]
    internal enum KeyExportPolicies
    {
        None = 0,
        AllowPlaintextExport = 1,
    }

    internal sealed class KeyCreationParameters
    {
        public KeyExportPolicies ExportPolicy { get; set; }
    }

    internal abstract class SignatureAlgorithm
    {
        public static Ed25519 Ed25519 { get; } = new();

        public abstract byte[] Sign(Key key, ReadOnlySpan<byte> data);
    }

    internal sealed class Ed25519 : SignatureAlgorithm
    {
        public override byte[] Sign(Key key, ReadOnlySpan<byte> data)
        {
            if (key is null)
                throw new ArgumentNullException(nameof(key));

            var signer = new Ed25519Signer();
            signer.Init(true, key.PrivateParameters);
            byte[] message = data.ToArray();
            signer.BlockUpdate(message, 0, message.Length);
            return signer.GenerateSignature();
        }
    }

    internal sealed class Key : IDisposable
    {
        private readonly KeyExportPolicies _exportPolicy;

        private Key(Ed25519PrivateKeyParameters privateParameters, KeyExportPolicies exportPolicy)
        {
            PrivateParameters = privateParameters;
            _exportPolicy = exportPolicy;
        }

        internal Ed25519PrivateKeyParameters PrivateParameters { get; }

        public static Key Create(SignatureAlgorithm algorithm, KeyCreationParameters creationParameters = null)
        {
            if (algorithm is not Ed25519)
                throw new NotSupportedException();

            byte[] seed = new byte[Ed25519PrivateKeyParameters.KeySize];

            using (var rng = System.Security.Cryptography.RandomNumberGenerator.Create())
            {
                rng.GetBytes(seed);
            }

            return new Key(new Ed25519PrivateKeyParameters(seed, 0), creationParameters?.ExportPolicy ?? KeyExportPolicies.None);
        }

        public static Key Import(SignatureAlgorithm algorithm, ReadOnlySpan<byte> blob, KeyBlobFormat format)
        {
            if (algorithm is not Ed25519 || format != KeyBlobFormat.RawPrivateKey)
                throw new NotSupportedException();

            if (blob.Length != Ed25519PrivateKeyParameters.KeySize)
                throw new FormatException("The key BLOB is not in the correct format.");

            return new Key(new Ed25519PrivateKeyParameters(blob.ToArray(), 0), KeyExportPolicies.None);
        }

        public byte[] Export(KeyBlobFormat format) => format switch
        {
            KeyBlobFormat.RawPublicKey => PrivateParameters.GeneratePublicKey().GetEncoded(),
            KeyBlobFormat.RawPrivateKey when (_exportPolicy & KeyExportPolicies.AllowPlaintextExport) != 0 => PrivateParameters.GetEncoded(),
            KeyBlobFormat.RawPrivateKey => throw new InvalidOperationException("The key does not allow plaintext export."),
            _ => throw new NotSupportedException(),
        };

        public void Dispose()
        {
        }
    }
}
#endif
