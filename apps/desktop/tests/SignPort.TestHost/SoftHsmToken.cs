// SPDX-License-Identifier: GPL-3.0-or-later
// Test code only. It owns the synthetic SoftHSM PIN: the product has no parameter, setting or path for one.
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Net.Pkcs11Interop.Common;
using Net.Pkcs11Interop.HighLevelAPI;
using SignPort.Cryptography;

namespace SignPort.TestHost;

/// <summary>One fresh SoftHSM token with synthetic keys, for the tests and the integration run.</summary>
public sealed class SoftHsmToken : IDisposable
{
    public const string NoKey = "no-key";
    public const string NoSign = "no-sign";
    public const string OtherMechanism = "other-mechanism";
    public const string LoginPerUse = "login-per-use";

    private const string SecurityOfficerPin = "synthetic-so-0000";
    private const string UserPin = "synthetic-user-0000";

    private static readonly Pkcs11InteropFactories Factories = new();
    private readonly Dictionary<string, PublicCertificate> others = new(StringComparer.Ordinal);
    private readonly string label = "signport-" + Guid.NewGuid().ToString("N")[..8];

    // Pkcs11Interop 5.3.0 imports "libdl", which glibc 2.34 and later ship only as libdl.so.2. The product runs on
    // Windows; only this test infrastructure loads a module on Linux, so the mapping lives here.
    static SoftHsmToken()
    {
        if (OperatingSystem.IsLinux())
        {
            NativeLibrary.SetDllImportResolver(
                typeof(Pkcs11InteropFactories).Assembly,
                (name, _, _) => name == "libdl" ? NativeLibrary.Load("libdl.so.2") : 0);
        }
    }

    private SoftHsmToken(string label) => this.label = label;

    public static Pkcs11TokenModel Model { get; } = new("SoftHSM project", "SoftHSM v2");

    /// <summary>The module to test, from SIGNPORT_SOFTHSM_MODULE; null where SoftHSM is not provided.</summary>
    public string? Module { get; } = Environment.GetEnvironmentVariable("SIGNPORT_SOFTHSM_MODULE");

    public RSA Key { get; } = RSA.Create(2048);

    public PublicCertificate Leaf { get; private set; } = new([]);

    public byte[] Authority { get; private set; } = [];

    public SoftHsmToken()
    {
        if (Module is null)
        {
            return;
        }

        using var authorityKey = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=AC SINTETICA PKCS11, O=SignPort Test", authorityKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 authority = request.CreateSelfSigned(now.AddDays(-2), now.AddDays(30));
        Authority = authority.RawData;
        Leaf = Issue(authority, Key, "TITULAR SINTETICO PKCS11");

        Initialize();
        Import(Key, Leaf.Der, 1, signs: true);
        Store(Authority, 2);
        var variants = new (string Name, byte Id, bool Signs, bool Stored, bool PerUse, CKM? Only)[]
        {
            (NoKey, 3, true, false, false, null),
            (NoSign, 4, false, true, false, null),
            (OtherMechanism, 5, true, true, false, CKM.CKM_SHA256_RSA_PKCS),
            (LoginPerUse, 6, true, true, true, null),
        };
        foreach (var variant in variants)
        {
            using var key = RSA.Create(2048);
            PublicCertificate certificate = Issue(authority, key, variant.Name);
            others.Add(variant.Name, certificate);
            if (variant.Stored)
            {
                Import(key, certificate.Der, variant.Id, variant.Signs, variant.PerUse, variant.Only);
            }
            else
            {
                Store(certificate.Der, variant.Id);
            }
        }
    }

    /// <summary>A token holding one given signer and its issuers, found again by its label.</summary>
    public static SoftHsmToken Create(string label, RSA key, byte[] leaf, IEnumerable<byte[]> issuers)
    {
        ArgumentNullException.ThrowIfNull(issuers);
        var token = new SoftHsmToken(label);
        token.Initialize();
        token.Import(key, leaf, 1, signs: true);
        byte id = 2;
        foreach (byte[] issuer in issuers)
        {
            token.Store(issuer, id++);
        }

        return token;
    }

    /// <summary>The login of this process on a token created earlier.</summary>
    public static IDisposable LoginTo(string label) => new Session(new SoftHsmToken(label));

    public PublicCertificate Certificate(string name) => others[name];

    /// <summary>The login of this process, held open; the provider's sessions share it.</summary>
    public IDisposable Login() => new Session(this);

    /// <summary>Whether any session of the token is authenticated, as seen by a new session.</summary>
    public bool LoggedIn(Pkcs11Provider provider)
    {
        ArgumentNullException.ThrowIfNull(provider);
        using var session = new Session(this, login: false);
        return session.Value.GetSessionInfo().State is CKS.CKS_RO_USER_FUNCTIONS or CKS.CKS_RW_USER_FUNCTIONS;
    }

    /// <summary>
    /// Adds a certificate that <paramref name="remove"/> destroys, both through the session of <paramref name="login"/>:
    /// closing another library instance would finalize the module under the provider being tested.
    /// </summary>
    public static PublicCertificate AddRemovable(IDisposable login, out Action remove)
    {
        ISession held = ((Session)login).Value;
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=REMOVABLE", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        byte[] der = certificate.RawData;
        held.CreateObject(CertificateTemplate(der, 7));
        remove = () =>
        {
            foreach (IObjectHandle handle in held.FindAllObjects([Attribute(CKA.CKA_CLASS, CKO.CKO_CERTIFICATE), Attribute(CKA.CKA_ID, [7])]))
            {
                held.DestroyObject(handle);
            }
        };
        return new PublicCertificate(der);
    }

    /// <summary>Imports a certificate and its synthetic private key, non-extractable.</summary>
    public void Import(RSA key, byte[] certificate, byte id, bool signs, bool loginPerUse = false, CKM? onlyMechanism = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        RSAParameters p = key.ExportParameters(true);
        var template = new List<IObjectAttribute>
        {
            Attribute(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY),
            Attribute(CKA.CKA_KEY_TYPE, CKK.CKK_RSA),
            Attribute(CKA.CKA_TOKEN, true),
            Attribute(CKA.CKA_PRIVATE, true),
            Attribute(CKA.CKA_SENSITIVE, true),
            Attribute(CKA.CKA_EXTRACTABLE, false),
            Attribute(CKA.CKA_SIGN, signs),
            Attribute(CKA.CKA_ALWAYS_AUTHENTICATE, loginPerUse),
            Attribute(CKA.CKA_ID, [id]),
            Attribute(CKA.CKA_MODULUS, p.Modulus!),
            Attribute(CKA.CKA_PUBLIC_EXPONENT, p.Exponent!),
            Attribute(CKA.CKA_PRIVATE_EXPONENT, p.D!),
            Attribute(CKA.CKA_PRIME_1, p.P!),
            Attribute(CKA.CKA_PRIME_2, p.Q!),
            Attribute(CKA.CKA_EXPONENT_1, p.DP!),
            Attribute(CKA.CKA_EXPONENT_2, p.DQ!),
            Attribute(CKA.CKA_COEFFICIENT, p.InverseQ!),
        };
        if (onlyMechanism is { } mechanism)
        {
            template.Add(Factories.ObjectAttributeFactory.Create(CKA.CKA_ALLOWED_MECHANISMS, new List<CKM> { mechanism }));
        }

        using (var session = new Session(this))
        {
            session.Value.CreateObject(template);
        }

        Store(certificate, id);
    }

    public void Store(byte[] certificate, byte id)
    {
        using var session = new Session(this);
        session.Value.CreateObject(CertificateTemplate(certificate, id));
    }

    private static List<IObjectAttribute> CertificateTemplate(byte[] certificate, byte id)
    {
        using var parsed = X509CertificateLoader.LoadCertificate(certificate);
        return
        [
            Attribute(CKA.CKA_CLASS, CKO.CKO_CERTIFICATE),
            Attribute(CKA.CKA_CERTIFICATE_TYPE, CKC.CKC_X_509),
            Attribute(CKA.CKA_TOKEN, true),
            Attribute(CKA.CKA_PRIVATE, false),
            Attribute(CKA.CKA_ID, [id]),
            Attribute(CKA.CKA_SUBJECT, parsed.SubjectName.RawData),
            Factories.ObjectAttributeFactory.Create(CKA.CKA_VALUE, certificate),
        ];
    }

    public void Dispose() => Key.Dispose();

    private static PublicCertificate Issue(X509Certificate2 authority, RSA key, string name)
    {
        var request = new CertificateRequest($"CN={name}, O=SignPort Test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 certificate = request.Create(
            authority, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(20), RandomNumberGenerator.GetBytes(8));
        return new PublicCertificate(certificate.RawData);
    }

    private static IObjectAttribute Attribute(CKA type, CKO value) => Factories.ObjectAttributeFactory.Create(type, value);

    private static IObjectAttribute Attribute(CKA type, CKK value) => Factories.ObjectAttributeFactory.Create(type, value);

    private static IObjectAttribute Attribute(CKA type, CKC value) => Factories.ObjectAttributeFactory.Create(type, value);

    private static IObjectAttribute Attribute(CKA type, bool value) => Factories.ObjectAttributeFactory.Create(type, value);

    private static IObjectAttribute Attribute(CKA type, byte[] value) => Factories.ObjectAttributeFactory.Create(type, value);

    private IPkcs11Library Library() => Factories.Pkcs11LibraryFactory.LoadPkcs11Library(Factories, Module!, AppType.MultiThreaded);

    private void Initialize()
    {
        using IPkcs11Library library = Library();
        ISlot free = library.GetSlotList(SlotsType.WithOrWithoutTokenPresent)
            .First(s => !s.GetTokenInfo().TokenFlags.TokenInitialized);
        free.InitToken(SecurityOfficerPin, label);
        ISlot created = Find(library);
        using ISession session = created.OpenSession(SessionType.ReadWrite);
        session.Login(CKU.CKU_SO, SecurityOfficerPin);
        session.InitPin(UserPin);
        session.Logout();
    }

    private ISlot Find(IPkcs11Library library) => library.GetSlotList(SlotsType.WithTokenPresent)
        .First(s => s.GetTokenInfo().Label.TrimEnd() == label);

    /// <summary>A library instance, a session on this token and, unless told otherwise, the user login.</summary>
    private sealed class Session : IDisposable
    {
        private readonly IPkcs11Library library;

        private const int Attempts = 40;

        /// <summary>
        /// SoftHSM keeps a token in files that another process rewrites while it logs in, so a process that starts at the
        /// same moment can briefly fail to find or open it (two hosts of the concurrency run). Only that is retried.
        /// </summary>
        public Session(SoftHsmToken token, bool login = true)
        {
            for (int attempt = 1; ; attempt++)
            {
                IPkcs11Library opened = token.Library();
                try
                {
                    ISession session = token.Find(opened).OpenSession(SessionType.ReadWrite);
                    if (login)
                    {
                        try
                        {
                            session.Login(CKU.CKU_USER, UserPin);
                        }
                        catch (Pkcs11Exception exception) when (exception.RV == CKR.CKR_USER_ALREADY_LOGGED_IN)
                        {
                            // Another session of this process holds the login.
                        }
                    }

                    library = opened;
                    Value = session;
                    return;
                }
                catch (Exception exception) when (exception is InvalidOperationException or Pkcs11Exception && attempt < Attempts)
                {
                    opened.Dispose();
                    Thread.Sleep(50);
                }
            }
        }

        public ISession Value { get; }

        public void Dispose()
        {
            // Another instance may already have finalized the module.
            try
            {
                Value.Dispose();
                library.Dispose();
            }
            catch (Pkcs11Exception exception) when (exception.RV is CKR.CKR_CRYPTOKI_NOT_INITIALIZED or CKR.CKR_SESSION_HANDLE_INVALID)
            {
            }
        }
    }
}
