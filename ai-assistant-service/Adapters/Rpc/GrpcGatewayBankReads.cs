using System.Globalization;
using System.Text.RegularExpressions;
using ArMoney.Assistant.Application;
using ArMoney.Assistant.Domain;
using Grpc.Core;
using Grpc.Net.Client;
using Wire=ArMoney.Gateway.Rpc.V1;
namespace ArMoney.Assistant.Adapters.Rpc;

public sealed class GrpcGatewayBankReads : IBankReads
{
    private readonly Wire.GatewayAssistantRpc.GatewayAssistantRpcClient client;
    private readonly string key;
    public GrpcGatewayBankReads(GrpcChannel channel,string key) : this(new Wire.GatewayAssistantRpc.GatewayAssistantRpcClient(channel),key) { }
    public GrpcGatewayBankReads(Wire.GatewayAssistantRpc.GatewayAssistantRpcClient client,string key)
    { if(!AssistantRpcCredentials.ValidKey(key)) throw new InvalidOperationException("Invalid callback credential"); this.client=client;this.key=key; }
    private async Task<T> Call<T>(string delegation,CancellationToken token,Func<Metadata,DateTime,CancellationToken,AsyncUnaryCall<T>> call)
    {
        if(!Regex.IsMatch(delegation,"^[A-Za-z0-9_-]{43}$")) throw new UnauthorizedException();
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);timeout.CancelAfter(TimeSpan.FromSeconds(10));
        var headers=new Metadata { {"x-assistant-gateway-key",key},{"x-assistant-delegation",delegation} };
        try { using var pending=call(headers,DateTime.UtcNow.AddSeconds(10),timeout.Token);return await pending.ResponseAsync; }
        // Transport authentication failures indicate peer/purpose misconfiguration, never session revocation.
        catch(RpcException) { throw new UnavailableException(); }
        catch(OperationCanceledException) when(!token.IsCancellationRequested) { throw new UnavailableException(); }
    }
    private static void Rejected(Wire.Rejection? rejection)
    {
        if(rejection?.HasCode==true && rejection.Code==Wire.RejectionCode.InvalidDelegation) throw new UnauthorizedException();
        throw new UnavailableException();
    }
    private static void Require(bool condition) { if(!condition) throw new UnavailableException(); }
    private static bool Id(string id)=>Guid.TryParseExact(id,"D",out var parsed) && parsed.ToString("D")==id;
    public async Task<IReadOnlyList<string>> WalletIds(string delegation,CancellationToken token)
    {
        var reply=await Call(delegation,token,(headers,deadline,cancel)=>client.ListWalletsAsync(new Wire.Empty(),headers,deadline,cancel));
        if(reply.ResultCase!=Wire.WalletsReply.ResultOneofCase.Wallets) Rejected(reply.Rejection);
        Require(reply.Wallets is not null && reply.Wallets.Wallets_.Count<=10);
        var wallets=reply.Wallets!.Wallets_;
        foreach(var wallet in wallets) Require(wallet.HasId && Id(wallet.Id) && wallet.HasCurrency && wallet.Currency==Wire.Currency.Aed && wallet.HasStatus && wallet.Status is Wire.WalletStatus.Active or Wire.WalletStatus.Closed && wallet.HasProvisioningStatus && wallet.ProvisioningStatus is Wire.ProvisioningStatus.Pending or Wire.ProvisioningStatus.Ready);
        var ids=wallets.Select(w=>w.Id).ToArray();Require(ids.Distinct().Count()==ids.Length);return ids;
    }
    public async Task<Wallet> Balance(string delegation,string walletId,CancellationToken token)
    {
        Require(Id(walletId));
        var reply=await Call(delegation,token,(headers,deadline,cancel)=>client.GetBalanceAsync(new Wire.BalanceRequest { WalletId=walletId },headers,deadline,cancel));
        if(reply.ResultCase!=Wire.BalanceReply.ResultOneofCase.Balance) Rejected(reply.Rejection);
        var balance=reply.Balance;
        Require(balance is not null && balance.HasWalletId && balance.WalletId==walletId && balance.HasCurrency && balance.Currency==Wire.Currency.Aed && balance.HasBalanceMinor && balance.BalanceMinor>=0);
        return new(walletId,"AED",balance!.BalanceMinor);
    }
    public async Task<IReadOnlyList<Transaction>> History(string delegation,CancellationToken token)
    {
        var reply=await Call(delegation,token,(headers,deadline,cancel)=>client.ReadPaymentHistoryAsync(new Wire.Empty(),headers,deadline,cancel));
        if(reply.ResultCase!=Wire.HistoryReply.ResultOneofCase.History) Rejected(reply.Rejection);
        var history=reply.History;
        Require(history is not null && history.Payments.Count<=50 && (!history.HasNextCursor || Regex.IsMatch(history.NextCursor,"^[A-Za-z0-9_-]{1,512}$")));
        var transactions=new List<Transaction>();DateTimeOffset? previous=null;string? previousId=null;var ids=new HashSet<string>();
        foreach(var payment in history!.Payments)
        {
            Require(payment.HasId && Id(payment.Id) && ids.Add(payment.Id) && payment.HasCreatedAt && payment.CreatedAt.Length<=64 && payment.HasCurrency && payment.Currency==Wire.Currency.Aed && payment.HasAmountMinor && payment.AmountMinor>0 && payment.HasDirection && payment.Direction is Wire.Direction.Incoming or Wire.Direction.Outgoing && payment.HasStatus && payment.Status is Wire.PaymentStatus.PaymentPending or Wire.PaymentStatus.Completed or Wire.PaymentStatus.Rejected);
            Require(Regex.IsMatch(payment.CreatedAt,@"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$") && DateTimeOffset.TryParse(payment.CreatedAt,CultureInfo.InvariantCulture,DateTimeStyles.None,out _));
            var created=DateTimeOffset.Parse(payment.CreatedAt,CultureInfo.InvariantCulture,DateTimeStyles.None);
            Require(payment.Direction!=Wire.Direction.Incoming || payment.Status==Wire.PaymentStatus.Completed);
            Require(previous is null || created<previous || created==previous && StringComparer.Ordinal.Compare(payment.Id,previousId)<0);
            transactions.Add(new(payment.Id,created,"AED",payment.AmountMinor,payment.Direction==Wire.Direction.Incoming?"incoming":"outgoing",payment.Status switch { Wire.PaymentStatus.PaymentPending=>"PENDING",Wire.PaymentStatus.Completed=>"COMPLETED",Wire.PaymentStatus.Rejected=>"REJECTED",_=>throw new UnavailableException() }));
            previous=created;previousId=payment.Id;
        }
        return transactions;
    }
}


