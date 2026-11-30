// TEST-ONLY PROCESS ENTRYPOINT. Never included in the normal assistant image.
// All financial reads, session checks, policy storage and transport are real.
// Only model response text is synthetic; this is not provider quality evidence.
using System.Net;
using System.Text;
using System.Text.Json;
using ArMoney.Assistant.Adapters;
using ArMoney.Assistant.Adapters.Rpc;
using ArMoney.Assistant.Application;
using ArMoney.Assistant.Domain;
using Npgsql;

static string Env(string name)=>Environment.GetEnvironmentVariable(name)??"";
if(Env("ASSISTANT_FIXTURE_MODE")!="synthetic-provider-only" || Env("INTERNAL_AUTH_KEY")!="" ||
    Env("OPENAI_API_KEY") is not ("" or "synthetic-assistant-process-only"))
    throw new InvalidOperationException("Test-only process configuration rejected");
var builder=WebApplication.CreateBuilder(args);builder.Logging.ClearProviders();
using var rpc=new PrivateRpcConfiguration(Env);
if(!rpc.Enabled || !rpc.OutboundEnabled) throw new InvalidOperationException("Fixture requires both private RPC directions");
builder.WebHost.ConfigureKestrel(options=> { options.Limits.MaxRequestBodySize=4096;rpc.ConfigureKestrel(options); });
var forward=Env("GATEWAY_ASSISTANT_KEY");var callback=Env("ASSISTANT_GATEWAY_KEY");
if(!AssistantRpcCredentials.ValidKey(forward) || !AssistantRpcCredentials.ValidKey(callback) || forward==callback) throw new InvalidOperationException("Invalid purpose configuration");
await using var data=NpgsqlDataSource.Create(Env("ASSISTANT_DATABASE_URL"));
var index=new PostgresPolicyIndex(data);
using var modelClient=new HttpClient(new SyntheticModelText()) { Timeout=TimeSpan.FromSeconds(25) };
var provider=new OpenAiProvider(modelClient,new ProviderConfiguration("synthetic-assistant-process-only","synthetic-process-fixture","synthetic-process-fixture",1m,1m,0.02m));
using var channel=rpc.CreateChannel(Env("GATEWAY_GRPC_TARGET"));
var reads=new GrpcGatewayBankReads(channel,callback);
using var permits=new SemaphoreSlim(4,4);
var turn=new AssistantTurn(reads,index,provider);
async Task<bool> Ready(CancellationToken cancellation) { try { return await index.Ready(cancellation); } catch { return false; } }
builder.Services.AddSingleton(new AssistantRpcRuntime(turn,permits,Ready,()=>true));
builder.Services.AddSingleton(new AssistantRpcCredentials(forward));
builder.Services.AddGrpc(options=> { options.MaxReceiveMessageSize=4096;options.MaxSendMessageSize=32768;options.EnableDetailedErrors=false;options.Interceptors.Add<AssistantRpcCredentials>(); });
var app=builder.Build();
app.MapGrpcService<AssistantRpcService>();app.MapGrpcService<AssistantRpcHealth>();
app.MapGet("/health/live",()=>Results.Json(new { status="live",fixture="synthetic-provider-only" }));
app.MapGet("/health/ready",async(CancellationToken token)=> { var ready=await Ready(token);return Results.Json(new { status=ready?"ready":"unavailable",provider_evaluation="synthetic_not_evaluated" },statusCode:ready?200:503); });
// No HTTP messages endpoint: successful public turns must use Java-to-C# gRPC.
await app.RunAsync();

sealed class SyntheticModelText : HttpMessageHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token)
    {
        // No underlying socket handler exists. Unexpected requests cannot escape.
        if(request.Method!=HttpMethod.Post || request.RequestUri?.AbsoluteUri!="https://api.openai.com/v1/responses" ||
            request.Headers.Authorization?.Parameter!="synthetic-assistant-process-only" || request.Content is null) throw new UnavailableException();
        using var payload=JsonDocument.Parse(await BoundedBody.Read(request.Content,16384,token));
        var root=payload.RootElement;
        if(root.GetProperty("model").GetString()!="synthetic-process-fixture" || root.GetProperty("store").GetBoolean()) throw new UnavailableException();
        var schema=root.GetProperty("text").GetProperty("format").GetProperty("name").GetString();
        string output;
        if(schema=="assistant_plan")
        {
            var question=root.GetProperty("input").GetString()??"";
            var specialist=AssistantTurn.Route(question).Specialist;
            output=JsonSerializer.Serialize(new { specialist=specialist switch { Specialist.Balances=>"balances",Specialist.LastTransaction=>"last_transaction",Specialist.Policy=>"policy",_=>"unsupported" },policy_intent=specialist==Specialist.Policy?"currencySupport":"unsupportedPolicy" });
        }
        else if(schema=="policy_answer")
        {
            using var evidence=JsonDocument.Parse(root.GetProperty("input").GetString()??throw new UnavailableException());
            var ids=evidence.RootElement.GetProperty("evidence").EnumerateArray().Select(item=>item.GetProperty("id").GetString()??throw new UnavailableException()).ToArray();
            output=JsonSerializer.Serialize(new { outcome=ids.Length==0?"insufficient_evidence":"answered",citation_ids=ids,refine=(string?)null });
        }
        else throw new UnavailableException();
        // Synthetic usage establishes the adapter's shape/budget path only.
        var response=JsonSerializer.Serialize(new { status="completed",output=new[] { new { type="message",content=new[] { new { type="output_text",text=output } } } },usage=new { output_tokens=64 } });
        return new HttpResponseMessage(HttpStatusCode.OK) { Content=new StringContent(response,Encoding.UTF8,"application/json") };
    }
}
