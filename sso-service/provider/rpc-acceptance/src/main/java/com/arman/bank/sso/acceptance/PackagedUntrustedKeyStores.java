package com.arman.bank.sso.acceptance;

import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.*;
import java.security.cert.*;
import java.util.*;
import static com.arman.bank.sso.acceptance.FixtureKeyStores.*;

/** Optional disposable packaged TLS negative. No key from this CA enters server trust. */
public final class PackagedUntrustedKeyStores {
    static void require(boolean valid){if(!valid)throw DriverSettings.refused();}
    static Properties validate(Properties values){
        require(values.stringPropertyNames().equals(Set.of("ca_password","store_password","trust_password")));
        var distinct=new HashSet<String>();
        for(String key:values.stringPropertyNames()){
            String value=values.getProperty(key);require(value!=null&&value.matches("[0-9a-f]{64}")&&distinct.add(value));
        }
        return values;
    }
    static void create(Path configuration)throws Exception{
        require(configuration.isAbsolute()&&!Files.isSymbolicLink(configuration)
            &&Files.isRegularFile(configuration,LinkOption.NOFOLLOW_LINKS)&&Files.size(configuration)<=4096);
        Path directory=configuration.getParent();
        require(directory.toRealPath().equals(directory)
            &&Files.getPosixFilePermissions(directory).equals(PosixFilePermissions.fromString("rwx------"))
            &&Files.getPosixFilePermissions(configuration).equals(PosixFilePermissions.fromString("rw-------")));
        var values=new Properties(){@Override public synchronized Object put(Object key,Object value){require(!containsKey(key));return super.put(key,value);}};
        try(var input=Files.newBufferedReader(configuration)){values.load(input);}validate(values);
        Path ordinary=directory.resolve("ca.crt");PackagedTlsProbeMain.privateFile(ordinary);
        Path ca=directory.resolve("packaged-untrusted-ca.p12"),certificate=directory.resolve("packaged-untrusted-ca.crt"),
            store=directory.resolve("packaged-untrusted-key.p12"),trust=directory.resolve("packaged-untrusted-trust.p12"),
            csr=directory.resolve("packaged-untrusted.csr"),signed=directory.resolve("packaged-untrusted.crt");
        for(Path path:List.of(ca,certificate,store,trust,csr,signed))fresh(path);
        String caPassword=values.getProperty("ca_password"),password=values.getProperty("store_password"),trustPassword=values.getProperty("trust_password");
        command(caPassword,args("-genkeypair","-alias","fixture-ca","-dname","CN=ArMoney Disposable UNTRUSTED Client CA","-keyalg","RSA","-keysize","2048","-sigalg","SHA256withRSA","-validity","2","-ext","bc:c","-ext","KU:critical=keyCertSign,cRLSign","-storetype","PKCS12","-keystore",ca.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-keypass:env","FIXTURE_STORE_PASSWORD","-noprompt"));protect(ca);
        command(caPassword,args("-exportcert","-rfc","-alias","fixture-ca","-keystore",ca.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-file",certificate.toString()));protect(certificate);
        command(password,args("-genkeypair","-alias","fixture-key","-dname","CN=rpc-probe","-keyalg","RSA","-keysize","2048","-sigalg","SHA256withRSA","-validity","2","-storetype","PKCS12","-keystore",store.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-keypass:env","FIXTURE_STORE_PASSWORD","-noprompt"));protect(store);
        command(password,args("-certreq","-alias","fixture-key","-keystore",store.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-file",csr.toString()));protect(csr);
        command(caPassword,args("-gencert","-rfc","-alias","fixture-ca","-keystore",ca.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-infile",csr.toString(),"-outfile",signed.toString(),"-validity","2","-ext","SAN=dns:rpc-probe","-ext","KU=digitalSignature,keyEncipherment","-ext","EKU=clientAuth"));protect(signed);
        command(password,args("-importcert","-alias","fixture-ca","-keystore",store.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-file",certificate.toString(),"-noprompt"));
        command(password,args("-importcert","-alias","fixture-key","-keystore",store.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-file",signed.toString(),"-noprompt"));
        command(trustPassword,args("-importcert","-alias","fixture-ca","-storetype","PKCS12","-keystore",trust.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-file",ordinary.toString(),"-noprompt"));protect(store);protect(trust);
        KeyStore keys=KeyStore.getInstance("PKCS12");try(var input=Files.newInputStream(store)){keys.load(input,password.toCharArray());}
        var leaf=(X509Certificate)keys.getCertificate("fixture-key");leaf.checkValidity();
        require(leaf.getExtendedKeyUsage().equals(List.of("1.3.6.1.5.5.7.3.2")));
        X509Certificate ordinaryCa;try(var input=Files.newInputStream(ordinary)){ordinaryCa=(X509Certificate)CertificateFactory.getInstance("X.509").generateCertificate(input);}
        boolean signedByOrdinary=false;try{leaf.verify(ordinaryCa.getPublicKey());signedByOrdinary=true;}catch(GeneralSecurityException expected){}
        require(!signedByOrdinary);
    }
    public static void main(String[] arguments){int code=1;try{require(arguments.length==1);create(Path.of(arguments[0]));code=0;}
        catch(Exception refused){System.err.println("Packaged negative PKI unavailable");}System.exit(code);}
}
