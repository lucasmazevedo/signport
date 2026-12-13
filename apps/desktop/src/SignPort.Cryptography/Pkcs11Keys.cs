// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Net.Pkcs11Interop.Common;
using Net.Pkcs11Interop.HighLevelAPI;
using SignPort.Contracts;

namespace SignPort.Cryptography;

/// <summary>
/// The PKCS#11 fallback (plan P2 §4.3). With <see cref="UserStoreSigningKeys"/>, the only type that reaches a
/// private key. It has no PIN: authentication is a login with a null PIN on a token that reports a protected
/// authentication path, on a module and token model of the allow-list. RSA signs with CKM_RSA_PKCS over a
/// DigestInfo built here, so the digest is never hashed again. Nothing is retried.
/// </summary>
public sealed class Pkcs11Provider(IReadOnlyList<Pkcs11Module> modules) : ICertificateStore, ISigningKeys, IDisposable
{
    private const int MaxSlots = 16;
    private const int MaxCertificates = 64;

    /// <summary>DER of the SHA-256 DigestInfo up to the digest itself (RFC 8017 §9.2).</summary>
    private static readonly byte[] DigestInfoPrefix =
        [0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20];

    private readonly Pkcs11InteropFactories factories = new();
    private readonly Dictionary<string, IPkcs11Library> libraries = new(StringComparer.Ordinal);
    private readonly HashSet<string> unusable = new(StringComparer.Ordinal);

    public static byte[] DigestInfo(byte[] sha256Digest)
    {
        ArgumentNullException.ThrowIfNull(sha256Digest);
        return sha256Digest.Length == 32
            ? [.. DigestInfoPrefix, .. sha256Digest]
            : throw new KeyProviderException(ErrorCodes.UnsupportedAlgorithm);
    }

    /// <summary>End-entity certificates with an identifier on verified tokens. No login and no key object.</summary>
    public IReadOnlyList<PublicCertificate> WithPrivateKey()
    {
        var found = new List<PublicCertificate>();
        foreach (Pkcs11Module module in modules)
        {
            try
            {
                foreach (ISlot slot in Slots(module))
                {
                    using ISession session = slot.OpenSession(SessionType.ReadOnly);
                    found.AddRange(Certificates(session).Where(c => c.Id.Length > 0 && !IsAuthority(c.Der))
                        .Select(c => new PublicCertificate(c.Der)));
                }
            }
            catch (Exception exception) when (exception is Pkcs11Exception or KeyProviderException)
            {
                // A module or token that cannot answer lists nothing; signing with it reports why.
            }
        }

        return found;
    }

    /// <summary>Issuers found among the certificates of the same token.</summary>
    public IReadOnlyList<byte[]> Chain(PublicCertificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        foreach (Pkcs11Module module in modules)
        {
            try
            {
                foreach (ISlot slot in Slots(module))
                {
                    using ISession session = slot.OpenSession(SessionType.ReadOnly);
                    var certificates = Certificates(session).ToList();
                    if (certificates.Any(c => new PublicCertificate(c.Der).Sha256 == certificate.Sha256))
                    {
                        return LocalChain.Build(certificate, certificates.Select(c => c.Der));
                    }
                }
            }
            catch (Exception exception) when (exception is Pkcs11Exception or KeyProviderException)
            {
                // As above: no chain from a token that cannot answer.
            }
        }

        return [];
    }

    public string? Refusal(string certificateSha256)
    {
        try
        {
            using ISigningKey checkedOnly = Open(certificateSha256, 0);
            return null;
        }
        catch (KeyProviderException exception)
        {
            return exception.Code;
        }
    }

    /// <summary>
    /// Checks everything that needs no login: it reaches no private key. The login and the key lookup
    /// happen in SignHash.
    /// </summary>
    public ISigningKey Open(string certificateSha256, nint parentWindow)
    {
        foreach (Pkcs11Module module in modules)
        {
            try
            {
                foreach (ISlot slot in Slots(module))
                {
                    using ISession session = slot.OpenSession(SessionType.ReadOnly);
                    byte[]? id = IdOf(session, certificateSha256);
                    if (id is null)
                    {
                        continue;
                    }

                    if (!slot.GetMechanismList().Contains(CKM.CKM_RSA_PKCS))
                    {
                        throw new KeyProviderException(ErrorCodes.UnsupportedAlgorithm);
                    }

                    // A token that would need an application-supplied PIN is refused before any login.
                    if (!module.SessionAuthenticatedByCaller && !slot.GetTokenInfo().TokenFlags.ProtectedAuthenticationPath)
                    {
                        throw new KeyProviderException(ErrorCodes.DriverUnavailable);
                    }

                    return new Key(this, module, slot, certificateSha256, id);
                }
            }
            catch (Pkcs11Exception exception)
            {
                throw Failure(exception);
            }
        }

        throw new KeyProviderException(ErrorCodes.CertificateNotFound);
    }

    public void Dispose()
    {
        foreach (IPkcs11Library library in libraries.Values)
        {
            library.Dispose();
        }

        libraries.Clear();
        unusable.Clear();
    }

    /// <summary>Numeric CKR codes only. Vendors differ: confirmed per middleware on real hardware.</summary>
    public static string Code(CKR result) => result switch
    {
        CKR.CKR_CANCEL or CKR.CKR_FUNCTION_CANCELED => ErrorCodes.PinCancelled,
        CKR.CKR_PIN_LOCKED => ErrorCodes.PinBlocked,
        CKR.CKR_DEVICE_REMOVED or CKR.CKR_TOKEN_NOT_PRESENT or CKR.CKR_SESSION_CLOSED or CKR.CKR_SESSION_HANDLE_INVALID => ErrorCodes.TokenRemoved,
        CKR.CKR_MECHANISM_INVALID or CKR.CKR_MECHANISM_PARAM_INVALID or CKR.CKR_KEY_TYPE_INCONSISTENT => ErrorCodes.UnsupportedAlgorithm,
        _ => ErrorCodes.DriverUnavailable,
    };

    private static KeyProviderException Failure(Pkcs11Exception exception) => new(Code(exception.RV), exception);

    /// <summary>Slots holding a token of a verified model. A module that is not loadable yields none.</summary>
    private IEnumerable<ISlot> Slots(Pkcs11Module module)
    {
        if (module.VerifiedTokens.Count == 0 || Load(module.Path) is not { } library)
        {
            yield break;
        }

        foreach (ISlot slot in library.GetSlotList(SlotsType.WithTokenPresent).Take(MaxSlots))
        {
            if (IsVerified(module, slot.GetTokenInfo()))
            {
                yield return slot;
            }
        }
    }

    private static bool IsVerified(Pkcs11Module module, ITokenInfo token) => token.TokenFlags.TokenInitialized
        && module.VerifiedTokens.Contains(new Pkcs11TokenModel(token.ManufacturerId.TrimEnd(), token.Model.TrimEnd()));

    /// <summary>
    /// One instance per module for the life of the provider. A module that failed to load is not run again.
    /// </summary>
    private IPkcs11Library? Load(string path)
    {
        if (libraries.TryGetValue(path, out IPkcs11Library? loaded))
        {
            return loaded;
        }

        if (unusable.Contains(path))
        {
            throw new KeyProviderException(ErrorCodes.DriverUnavailable);
        }

        if (!Pkcs11Modules.IsLoadable(path))
        {
            return null;
        }

        // Marked before the attempt, so a failure of any type leaves the module unused by this process.
        unusable.Add(path);
        nint handle = 0;
        IPkcs11Library? library = null;
        try
        {
            // Dependencies of the module come from its own directory or the system one, never the search path.
            handle = NativeLibrary.Load(path, typeof(Pkcs11Provider).Assembly,
                DllImportSearchPath.UseDllDirectoryForDependencies | DllImportSearchPath.System32);
            library = factories.Pkcs11LibraryFactory.LoadPkcs11Library(factories, path, AppType.MultiThreaded);
            if (library.GetInfo().CryptokiVersion.Split('.')[0] is not ("2" or "3"))
            {
                throw new KeyProviderException(ErrorCodes.DriverUnavailable);
            }

            libraries.Add(path, library);
            unusable.Remove(path);
            library = null;
            return libraries[path];
        }
        catch (Exception exception) when (exception is Pkcs11Exception or UnmanagedException
            or DllNotFoundException or BadImageFormatException or EntryPointNotFoundException)
        {
            throw new KeyProviderException(ErrorCodes.DriverUnavailable, exception);
        }
        finally
        {
            library?.Dispose();

            // The library object holds its own reference; this one only served to restrict the search.
            if (handle != 0)
            {
                NativeLibrary.Free(handle);
            }
        }
    }

    private IEnumerable<(byte[] Id, byte[] Der)> Certificates(ISession session)
    {
        var template = new List<IObjectAttribute>
        {
            factories.ObjectAttributeFactory.Create(CKA.CKA_CLASS, CKO.CKO_CERTIFICATE),
            factories.ObjectAttributeFactory.Create(CKA.CKA_CERTIFICATE_TYPE, CKC.CKC_X_509),
            factories.ObjectAttributeFactory.Create(CKA.CKA_TOKEN, true),
        };
        foreach (IObjectHandle handle in session.FindAllObjects(template).Take(MaxCertificates))
        {
            List<IObjectAttribute> values = session.GetAttributeValue(handle, [CKA.CKA_ID, CKA.CKA_VALUE]);
            byte[]? der = values[1].GetValueAsByteArray();
            if (der is { Length: > 0 })
            {
                yield return (values[0].GetValueAsByteArray() ?? [], der);
            }
        }
    }

    private byte[]? IdOf(ISession session, string certificateSha256) => Certificates(session)
        .Where(c => c.Id.Length > 0 && new PublicCertificate(c.Der).Sha256 == certificateSha256)
        .Select(c => c.Id)
        .FirstOrDefault();

    private static bool IsAuthority(byte[] der)
    {
        try
        {
            using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(der);
            return certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(c => c.CertificateAuthority);
        }
        catch (CryptographicException)
        {
            return true;
        }
    }

    private byte[] Sign(Pkcs11Module module, ISlot slot, string certificateSha256, byte[] id, byte[] sha256Digest)
    {
        byte[] input = DigestInfo(sha256Digest);
        try
        {
            using ISession session = slot.OpenSession(SessionType.ReadOnly);

            // The token may have been replaced since Open.
            if (!IsVerified(module, slot.GetTokenInfo())
                || IdOf(session, certificateSha256) is not { } current || !current.AsSpan().SequenceEqual(id))
            {
                throw new KeyProviderException(ErrorCodes.TokenRemoved);
            }

            bool loggedIn = false;
            if (session.GetSessionInfo().State is not (CKS.CKS_RO_USER_FUNCTIONS or CKS.CKS_RW_USER_FUNCTIONS))
            {
                if (module.SessionAuthenticatedByCaller || !slot.GetTokenInfo().TokenFlags.ProtectedAuthenticationPath)
                {
                    throw new KeyProviderException(ErrorCodes.DriverUnavailable);
                }

                // The token or reader collects the PIN on its own protected path.
                session.Login(CKU.CKU_USER, (byte[]?)null);
                loggedIn = true;
            }

            try
            {
                return session.Sign(
                    factories.MechanismFactory.Create(CKM.CKM_RSA_PKCS), SigningKeyOf(session, id), input);
            }
            finally
            {
                if (loggedIn)
                {
                    session.Logout();
                }
            }
        }
        catch (Pkcs11Exception exception)
        {
            throw Failure(exception);
        }
    }

    /// <summary>The one RSA private key of this identifier that may sign without a further login.</summary>
    private IObjectHandle SigningKeyOf(ISession session, byte[] id)
    {
        List<IObjectHandle> keys = session.FindAllObjects(
        [
            factories.ObjectAttributeFactory.Create(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY),
            factories.ObjectAttributeFactory.Create(CKA.CKA_KEY_TYPE, CKK.CKK_RSA),
            factories.ObjectAttributeFactory.Create(CKA.CKA_ID, id),
        ]);
        if (keys.Count != 1)
        {
            throw new KeyProviderException(ErrorCodes.DriverUnavailable);
        }

        List<IObjectAttribute> flags = session.GetAttributeValue(keys[0], [CKA.CKA_SIGN, CKA.CKA_ALWAYS_AUTHENTICATE]);
        if (!flags[0].GetValueAsBool())
        {
            throw new KeyProviderException(ErrorCodes.UnsupportedAlgorithm);
        }

        // A key that asks for a login per use needs a context login this provider does not perform.
        return !flags[1].CannotBeRead && flags[1].GetValueAsBool()
            ? throw new KeyProviderException(ErrorCodes.DriverUnavailable)
            : keys[0];
    }

    private sealed class Key(Pkcs11Provider provider, Pkcs11Module module, ISlot slot, string certificateSha256, byte[] id) : ISigningKey
    {
        public byte[] SignHash(byte[] sha256Digest) => provider.Sign(module, slot, certificateSha256, id, sha256Digest);

        public void Dispose()
        {
            // Sessions are opened and closed inside each operation.
        }
    }
}
