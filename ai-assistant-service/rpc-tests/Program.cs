using System.Net;
using System.Net.Security;
using Grpc.Net.Client;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ArMoney.Assistant.Adapters.Rpc;
using ArMoney.Assistant.Application;
using ArMoney.Assistant.Domain;
using Google.Protobuf;
using Grpc.Core;
using Grpc.Health.V1;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using A=ArMoney.Assistant.Rpc.V1;
using G=ArMoney.Gateway.Rpc.V1;

var passed=0;
void Check(bool condition,string name) { if(!condition) throw new Exception(name); passed++; }
async Task Fails<T>(Func<Task> action,string name) where T:Exception
{ try { await action(); } catch(T) { passed++;return; } throw new Exception(name); }
var key=new string('g',32);var callbackKey=new string('a',32);var handle=new string('h',43);
var metadata=new Metadata { {"x-gateway-assistant-key",key},{"x-assistant-delegation",handle} };
Check(AssistantRpcCredentials.Authenticate(metadata,key,false)==handle,"opaque context authenticated");
foreach(var name in new[]{"authorization","x-service-key","x-identity-id","x-assistant-gateway-key","x-armoney-proof-key"})
{
    var forged=new Metadata { {"x-gateway-assistant-key",key},{"x-assistant-delegation",handle},{name,"forbidden"} };
    await Fails<RpcException>(()=>Task.Run(()=>AssistantRpcCredentials.Authenticate(forged,key,false)),"forbidden metadata "+name);
}
await Fails<RpcException>(()=>Task.Run(()=>AssistantRpcCredentials.Authenticate(new Metadata { {"x-gateway-assistant-key",key},{"x-gateway-assistant-key",key},{"x-assistant-delegation",handle} },key,false)),"duplicate purpose key");
await Fails<RpcException>(()=>Task.Run(()=>AssistantRpcCredentials.Authenticate(metadata,key,true)),"health rejects delegation");
var absent=AssistantRpcMapping.Encode(new("policy","insufficient_evidence",[],new(null,null),[]));
var empty=AssistantRpcMapping.Encode(new("empty","answered",[],new(Array.Empty<Wallet>(),null),[]));
Check(absent.Facts.Wallets is null && empty.Facts.Wallets is not null && empty.Facts.Wallets.Wallets.Count==0,"null differs from empty facts");
var money=AssistantRpcMapping.Encode(new("balance","answered",[],new(new[]{new Wallet("11111111-1111-1111-1111-111111111111","AED",long.MaxValue)},null),[]));
Check(A.Answer.Parser.ParseFrom(money.ToByteArray()).Facts.Wallets.Wallets[0].BalanceMinor==long.MaxValue,"int64 roundtrip");
Check(new PrivateRpcConfiguration(_=>"").Enabled==false,"default HTTP transport");
await Fails<InvalidOperationException>(()=>Task.Run(()=>new PrivateRpcConfiguration(n=>n=="INTERNAL_RPC_TRANSPORT"?"fallback":"")),"unknown transport rejected");
var temporary=Path.Combine(Path.GetTempPath(),"assistant-rpc-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(temporary);
try
{
    using var rootKey=RSA.Create(2048);var rootRequest=new CertificateRequest("CN=synthetic-rpc-root",rootKey,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
    rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true,false,0,true));
    rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign,true));
    using var root=rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1),DateTimeOffset.UtcNow.AddDays(1));
    using var leafKey=RSA.Create(2048);var request=new CertificateRequest("CN=localhost",leafKey,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false,false,0,true));
    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature|X509KeyUsageFlags.KeyEncipherment,true));
    var purposes=new OidCollection { new("1.3.6.1.5.5.7.3.1"),new("1.3.6.1.5.5.7.3.2") };
    request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(purposes,true));var san=new SubjectAlternativeNameBuilder();san.AddIpAddress(IPAddress.Loopback);request.CertificateExtensions.Add(san.Build());
    using var signed=request.Create(root,DateTimeOffset.UtcNow.AddHours(-1),DateTimeOffset.UtcNow.AddHours(1),RandomNumberGenerator.GetBytes(16));
    using var leaf=signed.CopyWithPrivateKey(leafKey);
    using var rootPublic=X509CertificateLoader.LoadCertificate(root.RawData);
    var certs=new X509Certificate2Collection { leaf,rootPublic };var trust=new X509Certificate2Collection { X509CertificateLoader.LoadCertificate(root.RawData) };
    var keyFile=Path.Combine(temporary,"keys.p12");var trustFile=Path.Combine(temporary,"trust.p12");
    await File.WriteAllBytesAsync(keyFile,certs.Export(X509ContentType.Pkcs12,"synthetic-test-password")!);
    await File.WriteAllBytesAsync(trustFile,trust.Export(X509ContentType.Pkcs12,"synthetic-test-password")!);
    foreach(var cert in trust) cert.Dispose();
    var environment=new Dictionary<string,string> { ["INTERNAL_RPC_TRANSPORT"]="grpc",["RPC_TLS_KEYSTORE_LOCATION"]=keyFile,["RPC_TLS_TRUSTSTORE_LOCATION"]=trustFile,["RPC_TLS_KEYSTORE_PASSWORD"]="synthetic-test-password",["RPC_TLS_TRUSTSTORE_PASSWORD"]="synthetic-test-password",["RPC_TLS_KEY_PASSWORD"]="synthetic-test-password" };
    string Env(string n)=>environment.GetValueOrDefault(n,"");
    using var tls=new PrivateRpcConfiguration(Env);
    Check(tls.Validate(leaf,null,SslPolicyErrors.None,true) && tls.Validate(leaf,null,SslPolicyErrors.None,false),"trusted dual-purpose leaf");
    Check(!tls.Validate(leaf,null,SslPolicyErrors.RemoteCertificateNameMismatch,true),"hostname mismatch rejected");
    Check(!tls.Validate(root,null,SslPolicyErrors.None,true),"missing server EKU rejected");
    environment["RPC_TLS_KEY_PASSWORD"]="unequal";
    await Fails<InvalidOperationException>(()=>Task.Run(()=>new PrivateRpcConfiguration(Env)),"unequal private-key password rejected");environment["RPC_TLS_KEY_PASSWORD"]="synthetic-test-password";
    var builder=WebApplication.CreateBuilder();builder.Logging.ClearProviders();
    builder.WebHost.ConfigureKestrel(options=>options.Listen(IPAddress.Loopback,0,listen=> { listen.Protocols=HttpProtocols.Http2;listen.UseHttps(https=> { https.ServerCertificate=tls.Certificate;https.ClientCertificateMode=ClientCertificateMode.RequireCertificate;https.ClientCertificateValidation=(cert,chain,errors)=>tls.Validate(cert,chain,errors,false); }); }));
    var callback=new CallbackFixture(callbackKey,handle);
    using var permits=new SemaphoreSlim(4,4);
    var provider=new FixtureProvider();var turn=new AssistantTurn(new FixtureBank(),new FixtureIndex(),provider);
    builder.Services.AddSingleton(callback);builder.Services.AddSingleton(new AssistantRpcRuntime(turn,permits,_=>Task.FromResult(true)));
    builder.Services.AddSingleton(new AssistantRpcCredentials(key));
    builder.Services.AddGrpc(options=> { options.MaxReceiveMessageSize=4096;options.MaxSendMessageSize=65536; });
    // Callback fixture is exempt from the assistant's inbound purpose interceptor via service override.
    builder.Services.AddGrpc().AddServiceOptions<AssistantRpcService>(options=>options.Interceptors.Add<AssistantRpcCredentials>()).AddServiceOptions<AssistantRpcHealth>(options=>options.Interceptors.Add<AssistantRpcCredentials>());
    await using var app=builder.Build();app.MapGrpcService<AssistantRpcService>();app.MapGrpcService<AssistantRpcHealth>();app.MapGrpcService<CallbackFixture>();await app.StartAsync();
    try
    {
        var address=app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();var port=new Uri(address).Port;
        using var channel=tls.CreateChannel("127.0.0.1:"+port);var client=new A.AssistantRpc.AssistantRpcClient(channel);var health=new Health.HealthClient(channel);
        var answer=await client.RespondAsync(new A.RespondRequest { Message="balance" },metadata,DateTime.UtcNow.AddSeconds(5));
        Check(answer.Answer.Facts.Wallets.Wallets[0].BalanceMinor==12345,"real mTLS Respond");
        for(var i=0;i<4;i++) await permits.WaitAsync();
        try { Check((await client.RespondAsync(new A.RespondRequest { Message="balance" },metadata,DateTime.UtcNow.AddSeconds(5))).Rejection.Code==A.RejectionCode.ServerBusy,"shared turn capacity exhausted"); }
        finally { permits.Release(4); }
        provider.Block=true;
        await Fails<RpcException>(async()=>await client.RespondAsync(new A.RespondRequest { Message="balance" },metadata,DateTime.UtcNow.AddMilliseconds(150)),"caller deadline propagated");provider.Block=false;
        var status=await health.CheckAsync(new HealthCheckRequest(),new Metadata { {"x-gateway-assistant-key",key} },DateTime.UtcNow.AddSeconds(5));
        Check(status.Status==HealthCheckResponse.Types.ServingStatus.Serving,"purpose health no delegation");
        await Fails<RpcException>(async()=>await health.CheckAsync(new HealthCheckRequest(),metadata,DateTime.UtcNow.AddSeconds(5)),"health rejects handle over TLS");
        await Fails<RpcException>(async()=>await client.RespondAsync(new A.RespondRequest { Message="balance" },new Metadata { {"x-gateway-assistant-key",callbackKey},{"x-assistant-delegation",handle} },DateTime.UtcNow.AddSeconds(5)),"wrong direction key over TLS");
        Check((await client.RespondAsync(new A.RespondRequest(),metadata,DateTime.UtcNow.AddSeconds(5))).Rejection.Code==A.RejectionCode.InvalidRequest,"missing message rejected");
        await Fails<RpcException>(async()=>await client.RespondAsync(new A.RespondRequest { Message=new string('a',5000) },metadata,DateTime.UtcNow.AddSeconds(5)),"oversized protobuf rejected");
        using var mismatchHandler=new SocketsHttpHandler {
            ConnectCallback=async (_,cancel)=> { var socket=new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.InterNetwork,System.Net.Sockets.SocketType.Stream,System.Net.Sockets.ProtocolType.Tcp);try { await socket.ConnectAsync(IPAddress.Loopback,port,cancel);return new System.Net.Sockets.NetworkStream(socket,true); } catch { socket.Dispose();throw; } },
            SslOptions=new System.Net.Security.SslClientAuthenticationOptions { ClientCertificates=new X509CertificateCollection { tls.Certificate! },RemoteCertificateValidationCallback=(_,cert,chain,errors)=>cert is X509Certificate2 typed && tls.Validate(typed,chain,errors,true) }
        };
        using var wrongHost=GrpcChannel.ForAddress("https://mismatch.invalid:"+port,new GrpcChannelOptions { HttpHandler=mismatchHandler });
        await Fails<RpcException>(async()=>await new Health.HealthClient(wrongHost).CheckAsync(new HealthCheckRequest(),new Metadata { {"x-gateway-assistant-key",key} },DateTime.UtcNow.AddSeconds(5)),"actual SAN mismatch rejected");
        using(var missingCert=GrpcChannel.ForAddress("https://127.0.0.1:"+port,new GrpcChannelOptions { HttpHandler=new SocketsHttpHandler { SslOptions=new System.Net.Security.SslClientAuthenticationOptions { RemoteCertificateValidationCallback=(_,cert,chain,errors)=>cert is X509Certificate2 typed && tls.Validate(typed,chain,errors,true) } } }))
            await Fails<RpcException>(async()=>await new Health.HealthClient(missingCert).CheckAsync(new HealthCheckRequest(),new Metadata { {"x-gateway-assistant-key",key} },DateTime.UtcNow.AddSeconds(3)),"missing client certificate rejected");
        var reads=new GrpcGatewayBankReads(channel,callbackKey);
        Check((await reads.WalletIds(handle,CancellationToken.None)).Single()==FixtureBank.Id,"typed callback wallet projection");
        Check((await reads.Balance(handle,FixtureBank.Id,CancellationToken.None)).BalanceMinor==long.MaxValue,"callback int64 exact");
        Check((await reads.History(handle,CancellationToken.None)).Count==0,"empty history stays empty");
        callback.Invalid=true;
        await Fails<UnavailableException>(()=>reads.Balance(handle,FixtureBank.Id,CancellationToken.None),"absent amount not default zero");callback.Invalid=false;
        callback.UnknownCurrency=true;await Fails<UnavailableException>(()=>reads.Balance(handle,FixtureBank.Id,CancellationToken.None),"unknown callback enum rejected");callback.UnknownCurrency=false;
        callback.Revoked=true;
        await Fails<UnauthorizedException>(()=>reads.WalletIds(handle,CancellationToken.None),"typed revoked delegation");
    }
    finally { await app.StopAsync(); }
}
finally { Directory.Delete(temporary,true); }
Console.WriteLine($"Passed {passed} synthetic private RPC assertions; no database, provider or live banking evidence.");

public sealed class FixtureBank : IBankReads
{
    public const string Id="11111111-1111-1111-1111-111111111111";
    public Task<IReadOnlyList<string>> WalletIds(string d,CancellationToken t)=>Task.FromResult<IReadOnlyList<string>>(new[]{Id});
    public Task<Wallet> Balance(string d,string id,CancellationToken t)=>Task.FromResult(new Wallet(id,"AED",12345));
    public Task<IReadOnlyList<Transaction>> History(string d,CancellationToken t)=>Task.FromResult<IReadOnlyList<Transaction>>(Array.Empty<Transaction>());
}
public sealed class FixtureProvider : IProvider
{
    public bool Block { get;set; }
    public bool Configured=>true;public decimal CostLimit=>0.02m;
    public async Task<Handoff> Plan(string q,TurnBudget b,CancellationToken t) { if(Block) await Task.Delay(Timeout.Infinite,t);return new Handoff(Specialist.Balances,""); }
    public Task<PolicyOutput> Answer(string q,IReadOnlyList<Chunk> c,TurnBudget b,CancellationToken t)=>throw new InvalidOperationException();
}
public sealed class FixtureIndex : IPolicyIndex
{
    public Task<bool> Ready(CancellationToken t)=>Task.FromResult(true);
    public Task<IReadOnlyList<Chunk>> Search(string q,TurnBudget b,CancellationToken t)=>throw new InvalidOperationException();
}
public sealed class CallbackFixture(string key,string handle) : G.GatewayAssistantRpc.GatewayAssistantRpcBase
{
    public bool Invalid { get;set; } public bool Revoked { get;set; } public bool UnknownCurrency { get;set; }
    private void Verify(ServerCallContext context)
    { if(context.RequestHeaders.GetValue("x-assistant-gateway-key")!=key || context.RequestHeaders.GetValue("x-assistant-delegation")!=handle || context.RequestHeaders.Any(e=>e.Key=="authorization" || e.Key=="x-service-key")) throw new RpcException(new Status(StatusCode.Unauthenticated,"invalid")); }
    public override Task<G.WalletsReply> ListWallets(G.Empty request,ServerCallContext context)
    {
        Verify(context);if(Revoked)return Task.FromResult(new G.WalletsReply { Rejection=new G.Rejection { Code=G.RejectionCode.InvalidDelegation } });
        var wallets=new G.Wallets();wallets.Wallets_.Add(new G.Wallet { Id=FixtureBank.Id,Currency=G.Currency.Aed,Status=G.WalletStatus.Active,ProvisioningStatus=G.ProvisioningStatus.Ready });
        return Task.FromResult(new G.WalletsReply { Wallets=wallets });
    }
    public override Task<G.BalanceReply> GetBalance(G.BalanceRequest request,ServerCallContext context)
    { Verify(context);var balance=new G.Balance { WalletId=request.WalletId,Currency=UnknownCurrency?(G.Currency)99:G.Currency.Aed };if(!Invalid)balance.BalanceMinor=long.MaxValue;return Task.FromResult(new G.BalanceReply { Balance=balance }); }
    public override Task<G.HistoryReply> ReadPaymentHistory(G.Empty request,ServerCallContext context)
    { Verify(context);return Task.FromResult(new G.HistoryReply { History=new G.History() }); }
}








