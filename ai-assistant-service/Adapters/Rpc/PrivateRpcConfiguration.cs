using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Grpc.Net.Client;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
namespace ArMoney.Assistant.Adapters.Rpc;

// Service-local technical transport: never reads INTERNAL_AUTH_KEY or bank sessions.
public sealed class PrivateRpcConfiguration : IDisposable
{
    public bool Enabled { get; }
    public bool OutboundEnabled { get; }
    public int Port { get; }
    public IPAddress BindAddress { get; }
    public X509Certificate2? Certificate { get; }
    private readonly X509Certificate2Collection roots = new();
    private readonly X509Certificate2Collection certificates = new();
    public PrivateRpcConfiguration(Func<string,string> env)
    {
        var enabled = env("INTERNAL_GRPC_ENABLED"); var transport = env("INTERNAL_RPC_TRANSPORT");
        if (enabled is not ("" or "false" or "true") || transport is not ("" or "http" or "grpc")) throw Invalid();
        Enabled = enabled == "true"; OutboundEnabled = transport == "grpc";
        Port = 9090; BindAddress = IPAddress.Any;
        if (!Enabled && !OutboundEnabled) return;
        var port = env("INTERNAL_GRPC_PORT");
        if (port != "" && (!int.TryParse(port, out var number) || number < 1 || number > 65535)) throw Invalid();
        if (port != "") Port = int.Parse(port);
        var bind = env("INTERNAL_GRPC_BIND_ADDRESS");
        if (bind != "") { if (!IPAddress.TryParse(bind, out var address)) throw Invalid(); BindAddress = address; }
        var password = Required(env,"RPC_TLS_KEYSTORE_PASSWORD");
        if (password != Required(env,"RPC_TLS_KEY_PASSWORD")) throw Invalid();
        try
        {
            certificates = X509CertificateLoader.LoadPkcs12CollectionFromFile(Required(env,"RPC_TLS_KEYSTORE_LOCATION"), password, OperatingSystem.IsWindows() ? X509KeyStorageFlags.UserKeySet : X509KeyStorageFlags.EphemeralKeySet);
            var keys = certificates.Cast<X509Certificate2>().Where(c=>c.HasPrivateKey).ToArray();
            if (keys.Length != 1) throw Invalid();
            Certificate = keys[0];
            var trust = X509CertificateLoader.LoadPkcs12CollectionFromFile(Required(env,"RPC_TLS_TRUSTSTORE_LOCATION"), Required(env,"RPC_TLS_TRUSTSTORE_PASSWORD"), X509KeyStorageFlags.EphemeralKeySet);
            try
            {
                foreach (var cert in trust)
                {
                    if (cert.HasPrivateKey || !cert.Extensions.OfType<X509BasicConstraintsExtension>().Any(e=>e.CertificateAuthority)) throw Invalid();
                    roots.Add(X509CertificateLoader.LoadCertificate(cert.RawData));
                }
            }
            finally { foreach (var cert in trust) cert.Dispose(); }
            if (roots.Count == 0 || !Validate(Certificate, null, SslPolicyErrors.None, false) || !Validate(Certificate, null, SslPolicyErrors.None, true)) throw Invalid();
        }
        catch { Dispose(); throw Invalid(); }
    }
    private static string Required(Func<string,string> env,string name)
    { var value=env(name); if(string.IsNullOrWhiteSpace(value) || value.Length>4096) throw Invalid(); return value; }
    private static InvalidOperationException Invalid() => new("Invalid private RPC configuration");
    public void ConfigureKestrel(KestrelServerOptions options)
    {
        if (!Enabled) return;
        options.Limits.MaxRequestHeadersTotalSize = 16384;
        options.ListenAnyIP(8080, listen => listen.Protocols = HttpProtocols.Http1);
        options.Listen(BindAddress, Port, listen =>
        {
            listen.Protocols = HttpProtocols.Http2;
            listen.UseHttps(tls =>
            {
                tls.ServerCertificate = Certificate;
                tls.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
                tls.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
                tls.ClientCertificateValidation = (cert,chain,errors)=>Validate(cert,chain,errors,false);
            });
        });
    }
    public bool Validate(X509Certificate2? cert, X509Chain? suppliedChain, SslPolicyErrors errors, bool server)
    {
        // Preserve platform SAN/hostname validation. Only replace its root-trust decision.
        if (cert is null || (errors & (SslPolicyErrors.RemoteCertificateNameMismatch | SslPolicyErrors.RemoteCertificateNotAvailable)) != 0) return false;
        var purpose = server ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2";
        if (!cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().Any(e=>e.EnhancedKeyUsages.Cast<Oid>().Any(o=>o.Value==purpose))) return false;
        using var chain=new X509Chain();
        chain.ChainPolicy.TrustMode=X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.AddRange(roots);
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(purpose));
        chain.ChainPolicy.RevocationMode=X509RevocationMode.NoCheck; // Private ephemeral PKI; no external CRL network calls.
        chain.ChainPolicy.DisableCertificateDownloads=true;
        chain.ChainPolicy.ExtraStore.AddRange(certificates);
        if(suppliedChain is not null) foreach(var item in suppliedChain.ChainElements) chain.ChainPolicy.ExtraStore.Add(item.Certificate);
        return chain.Build(cert);
    }
    public GrpcChannel CreateChannel(string target)
    {
        if(!OutboundEnabled || Certificate is null || !Uri.TryCreate("https://"+target,UriKind.Absolute,out var uri) || uri.UserInfo!="" || uri.Query!="" || uri.Fragment!="" || uri.AbsolutePath!="/" || uri.Port<1 || !target.Contains(':')) throw Invalid();
        var handler=new SocketsHttpHandler { AllowAutoRedirect=false, ConnectTimeout=TimeSpan.FromSeconds(2), MaxResponseHeadersLength=16 };
        handler.SslOptions=new SslClientAuthenticationOptions
        {
            ClientCertificates=new X509CertificateCollection { Certificate },
            EnabledSslProtocols=SslProtocols.Tls12 | SslProtocols.Tls13,
            RemoteCertificateValidationCallback=(_,cert,chain,errors)=>cert is X509Certificate2 typed && Validate(typed,chain,errors,true)
        };
        return GrpcChannel.ForAddress(uri,new GrpcChannelOptions { HttpHandler=handler, DisposeHttpClient=true, MaxSendMessageSize=4096, MaxReceiveMessageSize=65536, MaxRetryAttempts=1 });
    }
    public void Dispose() { foreach(var cert in certificates) cert.Dispose(); foreach(var cert in roots) cert.Dispose(); }
    public override string ToString()=>"PrivateRpcConfiguration[credentials=REDACTED]";
}


