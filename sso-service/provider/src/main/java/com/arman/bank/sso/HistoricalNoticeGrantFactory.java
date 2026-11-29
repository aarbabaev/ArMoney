package com.arman.bank.sso;

import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.protocol.oidc.grants.*;
import java.util.Set;

/** Same stock grant ID/shortcut; OFF returns the literal stock implementation. */
public final class HistoricalNoticeGrantFactory extends AuthorizationCodeGrantTypeFactory {
    private boolean enabled;
    public HistoricalNoticeGrantFactory(){}
    HistoricalNoticeGrantFactory(boolean enabled){this.enabled=enabled;}
    @Override public void init(Config.Scope scope){super.init(scope);String flag=System.getenv().getOrDefault(HistoricalNoticeConfiguration.FLAG,"false");HistoricalNoticeCrypto.require(Set.of("true","false").contains(flag));enabled=flag.equals("true");}
    @Override public OAuth2GrantType create(KeycloakSession session){var stock=super.create(session);return enabled?new HistoricalNoticeGrant(stock):stock;}
    @Override public int order(){return 1000;}
}
