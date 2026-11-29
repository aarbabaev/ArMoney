package com.arman.bank.runtime.rpc;

/** Explicit server-configured DNS or IPv4 authority; never derived from client input. */
public record RpcEndpoint(String host, int port) {
    public RpcEndpoint {
        if (host == null || host.length() > 253 || !host.matches("[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?")
                || host.contains("..") || port < 1 || port > 65535)
            throw new IllegalArgumentException("Invalid private RPC endpoint");
        for (String label : host.split("\\."))
            if (label.length() > 63 || label.startsWith("-") || label.endsWith("-"))
                throw new IllegalArgumentException("Invalid private RPC endpoint");
    }
    public static RpcEndpoint parse(String configured) {
        if (configured == null || !configured.matches("[^:]+:[1-9][0-9]{0,4}"))
            throw new IllegalArgumentException("Private RPC endpoint must be host:port");
        int colon = configured.indexOf(':');
        return new RpcEndpoint(configured.substring(0, colon), Integer.parseInt(configured.substring(colon + 1)));
    }
}
