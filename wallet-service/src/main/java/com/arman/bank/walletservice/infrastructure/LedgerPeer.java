package com.arman.bank.walletservice.infrastructure;

import com.arman.bank.walletservice.application.LedgerAccounts;
import com.arman.bank.walletservice.application.LedgerBalances;

/** Owns the selected outbound ledger transport and its application ports. */
public interface LedgerPeer extends LedgerAccounts, LedgerBalances, AutoCloseable {
    @Override void close();
}
