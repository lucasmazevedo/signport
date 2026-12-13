// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using SignPort.Contracts;

namespace SignPort.Security;

/// <summary>ES256 with the platform ECDsa; signatures are the 64-byte IEEE P1363 R||S, never DER.</summary>
public static class Es256
{
    public const int SignatureBytes = 64;

    public static bool Verify(PublicJwk key, ReadOnlySpan<byte> signingInput, ReadOnlySpan<byte> signature)
    {
        if (signature.Length != SignatureBytes)
        {
            return false;
        }

        using ECDsa? ecdsa = Import(key);
        return ecdsa is not null
            && ecdsa.VerifyData(signingInput, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    /// <summary>True only for two canonical 32-byte coordinates of a point on P-256.</summary>
    public static bool IsUsable(PublicJwk key)
    {
        using ECDsa? ecdsa = Import(key);
        return ecdsa is not null;
    }

    /// <summary>RFC 7638 SHA-256 thumbprint, base64url without padding.</summary>
    public static string Thumbprint(PublicJwk key)
    {
        // Required members in lexicographic order, no white space. The coordinates are canonical base64url.
        string canonical = $$"""{"crv":"P-256","kty":"EC","x":"{{key.X}}","y":"{{key.Y}}"}""";
        return Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(canonical)));
    }

    private static ECDsa? Import(PublicJwk key)
    {
        byte[]? x = Base64UrlStrict.Decode(key.X);
        byte[]? y = Base64UrlStrict.Decode(key.Y);
        if (x is not { Length: 32 } || y is not { Length: 32 })
        {
            return null;
        }

        try
        {
            return ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = x, Y = y } });
        }
        // Windows reports a point that is not on the curve as PlatformNotSupportedException.
        catch (Exception exception) when (exception is CryptographicException or PlatformNotSupportedException)
        {
            return null;
        }
    }
}
