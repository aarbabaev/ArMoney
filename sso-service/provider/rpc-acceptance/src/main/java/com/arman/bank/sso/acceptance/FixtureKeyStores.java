package com.arman.bank.sso.acceptance;

import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.*;
import java.util.*;
import java.util.concurrent.TimeUnit;

/** Creates only short-lived synthetic TLS fixtures; no Docker, network or service operation. */
public final class FixtureKeyStores {
    static final List<String> ROLES=List.of("auth-backend","auth-secondary","user-service","production-controller","sso-service","auth-service","rpc-probe","edge","smtp-sink");
    private static void require(boolean valid){if(!valid)throw DriverSettings.refused();}
    static void command(String password,List<String> arguments)throws Exception{
        var all=new ArrayList<String>();all.add(Path.of(System.getProperty("java.home"),"bin","keytool").toString());all.addAll(arguments);
        var builder=new ProcessBuilder(all).redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD);
        builder.environment().clear();builder.environment().put("FIXTURE_STORE_PASSWORD",password);
        var process=builder.start();
        try{if(!process.waitFor(30,TimeUnit.SECONDS)){process.destroyForcibly();process.waitFor(5,TimeUnit.SECONDS);throw DriverSettings.refused();}require(process.exitValue()==0);}
        finally{if(process.isAlive())process.destroyForcibly();}
    }
    static List<String> args(String... value){return new ArrayList<>(List.of(value));}
    static void protect(Path path)throws Exception{Files.setPosixFilePermissions(path,PosixFilePermissions.fromString("rw-------"));}
    static void fresh(Path path){require(!Files.exists(path,LinkOption.NOFOLLOW_LINKS));}
    static void create(Path configuration)throws Exception{
        require(configuration.isAbsolute()&&!Files.isSymbolicLink(configuration)&&Files.isRegularFile(configuration,LinkOption.NOFOLLOW_LINKS)&&Files.size(configuration)<=16384);
        Path directory=configuration.getParent();
        require(directory.toRealPath().equals(directory)&&Files.getPosixFilePermissions(directory).equals(PosixFilePermissions.fromString("rwx------"))
            &&Files.getPosixFilePermissions(configuration).equals(PosixFilePermissions.fromString("rw-------")));
        var values=new Properties();try(var reader=Files.newBufferedReader(configuration)){values.load(reader);}
        Set<String> expected=new HashSet<>(Set.of("ca_password"));for(String role:ROLES){expected.add(role+".store_password");expected.add(role+".trust_password");}
        require(values.stringPropertyNames().equals(expected));var distinct=new HashSet<String>();
        for(String key:expected){String value=values.getProperty(key);require(value!=null&&value.matches("[0-9a-f]{64}")&&distinct.add(value));}
        Path ca=directory.resolve("ca.p12"),certificate=directory.resolve("ca.crt");fresh(ca);fresh(certificate);
        String caPassword=values.getProperty("ca_password");
        command(caPassword,args("-genkeypair","-alias","fixture-ca","-dname","CN=ArMoney Disposable RPC CA","-keyalg","RSA","-keysize","2048","-sigalg","SHA256withRSA","-validity","2","-ext","bc:c","-ext","KU:critical=keyCertSign,cRLSign","-storetype","PKCS12","-keystore",ca.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-keypass:env","FIXTURE_STORE_PASSWORD","-noprompt"));protect(ca);
        command(caPassword,args("-exportcert","-rfc","-alias","fixture-ca","-keystore",ca.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-file",certificate.toString()));protect(certificate);
        for(String role:ROLES){
            String password=values.getProperty(role+".store_password"),trustPassword=values.getProperty(role+".trust_password");
            Path store=directory.resolve(role+"-key.p12"),trust=directory.resolve(role+"-trust.p12"),csr=directory.resolve(role+".csr"),signed=directory.resolve(role+".crt");
            for(Path path:List.of(store,trust,csr,signed))fresh(path);
            String dns=role.equals("edge")?"fixture.local":role.equals("smtp-sink")?"sandbox.smtp.mailtrap.io":role;
            command(password,args("-genkeypair","-alias","fixture-key","-dname","CN="+dns,"-keyalg","RSA","-keysize","2048","-sigalg","SHA256withRSA","-validity","2","-storetype","PKCS12","-keystore",store.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-keypass:env","FIXTURE_STORE_PASSWORD","-noprompt"));protect(store);
            command(password,args("-certreq","-alias","fixture-key","-keystore",store.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-file",csr.toString()));protect(csr);
            command(caPassword,args("-gencert","-rfc","-alias","fixture-ca","-keystore",ca.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-infile",csr.toString(),"-outfile",signed.toString(),"-validity","2","-ext","SAN=dns:"+dns,"-ext","KU=digitalSignature,keyEncipherment","-ext","EKU=serverAuth,clientAuth"));protect(signed);
            command(password,args("-importcert","-alias","fixture-ca","-keystore",store.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-file",certificate.toString(),"-noprompt"));
            command(password,args("-importcert","-alias","fixture-key","-keystore",store.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-file",signed.toString(),"-noprompt"));
            command(trustPassword,args("-importcert","-alias","fixture-ca","-storetype","PKCS12","-keystore",trust.toString(),"-storepass:env","FIXTURE_STORE_PASSWORD","-file",certificate.toString(),"-noprompt"));protect(store);protect(trust);
            if(role.equals("edge")||role.equals("smtp-sink")){
                KeyStore keys=KeyStore.getInstance("PKCS12");try(var input=Files.newInputStream(store)){keys.load(input,password.toCharArray());}
                Key key=keys.getKey("fixture-key",password.toCharArray());require(key instanceof PrivateKey);
                String pem="-----BEGIN PRIVATE KEY-----\n"+Base64.getMimeEncoder(64,new byte[]{'\n'}).encodeToString(key.getEncoded())+"\n-----END PRIVATE KEY-----\n";
                Path target=directory.resolve(role+".key");fresh(target);Files.writeString(target,pem,StandardOpenOption.CREATE_NEW);protect(target);
            }
        }
    }
    public static void main(String[] args){int code=1;try{require(args.length==1);create(Path.of(args[0]));code=0;}
        catch(Exception refused){System.err.println("Fixture PKI unavailable");}System.exit(code);}
}
