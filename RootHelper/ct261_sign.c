#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include "ct261_keys.h"

/* ---------- buffer ---------- */
typedef struct { uint8_t *p; size_t n, cap; } B;
static void b_init(B *b){ b->p=NULL; b->n=0; b->cap=0; }
static void b_free(B *b){ free(b->p); b->p=NULL; b->n=0; b->cap=0; }
static void b_reserve(B *b, size_t extra){ if(b->n+extra>b->cap){ size_t nc=b->cap?b->cap*2:256; while(nc<b->n+extra) nc*=2; b->p=realloc(b->p,nc); b->cap=nc; } }
static void b_put(B *b, const void *d, size_t n){ if(!n) return; b_reserve(b,n); memcpy(b->p+b->n,d,n); b->n+=n; }
static void b_byte(B *b, uint8_t c){ b_put(b,&c,1); }
static void b_der_len(B *b, size_t n){
    if(n<0x80){ b_byte(b,(uint8_t)n); }
    else { uint8_t tmp[8]; int i=0; while(n){ tmp[i++]=(uint8_t)(n&0xff); n>>=8; } b_byte(b,(uint8_t)(0x80|i)); while(i--) b_byte(b,tmp[i]); }
}
static void b_tlv(B *b, uint8_t tag, const uint8_t *d, size_t n){ b_byte(b,tag); b_der_len(b,n); b_put(b,d,n); }
static void b_tlv_buf(B *b, uint8_t tag, const B *content){ b_tlv(b,tag,content->p,content->n); }

/* ---------- DER constants ---------- */
static const uint8_t OID_SHA256[] = {0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01};
static const uint8_t OID_SHA256_RSA[] = {0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0b};
static const uint8_t OID_SIGNED_DATA[] = {0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x07,0x02};
static const uint8_t OID_DATA[] = {0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x07,0x01};
static const uint8_t OID_CONTENT_TYPE[] = {0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x09,0x03};
static const uint8_t OID_MESSAGE_DIGEST[] = {0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x09,0x04};
static const uint8_t OID_AGILITY_V2[] = {0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x63,0x64,0x09,0x02};

static void append_algid(B *out, const uint8_t *oid, size_t oidlen){
    B c; b_init(&c); b_put(&c,oid,oidlen); b_byte(&c,0x05); b_byte(&c,0x00);
    b_tlv_buf(out,0x30,&c); b_free(&c);
}
static void append_attr(B *attrs, const uint8_t *oid, size_t oidlen, const uint8_t *val, size_t vallen){
    B set; b_init(&set); b_put(&set,val,vallen); B set_tlv; b_init(&set_tlv); b_tlv_buf(&set_tlv,0x31,&set);
    B content; b_init(&content); b_put(&content,oid,oidlen); b_put(&content,set_tlv.p,set_tlv.n);
    b_tlv_buf(attrs,0x30,&content);
    b_free(&set); b_free(&set_tlv); b_free(&content);
}
static int sha256_buf(const uint8_t *d, size_t n, uint8_t out[32]){
    unsigned int l=0; return EVP_Digest(d,n,out,&l,EVP_sha256(),NULL)==1 && l==32;
}
static int rsa_sign_sha256(EVP_PKEY *key, const uint8_t *d, size_t n, uint8_t **sig, size_t *siglen){
    EVP_MD_CTX *ctx=EVP_MD_CTX_new(); if(!ctx) return 0;
    int ok=0; size_t sl=0;
    if(EVP_DigestSignInit(ctx,NULL,EVP_sha256(),NULL,key)!=1) goto end;
    if(EVP_DigestSignUpdate(ctx,d,n)!=1) goto end;
    if(EVP_DigestSignFinal(ctx,NULL,&sl)!=1) goto end;
    *sig=malloc(sl); if(!*sig) goto end;
    if(EVP_DigestSignFinal(ctx,*sig,&sl)!=1){ free(*sig); *sig=NULL; goto end; }
    *siglen=sl; ok=1;
end: EVP_MD_CTX_free(ctx); return ok;
}

static X509 *load_cert(const char *pem){ BIO *b=BIO_new_mem_buf(pem,-1); if(!b) return NULL; X509 *x=PEM_read_bio_X509(b,NULL,NULL,NULL); BIO_free(b); return x; }
static EVP_PKEY *load_key(const char *pem){ BIO *b=BIO_new_mem_buf(pem,-1); if(!b) return NULL; EVP_PKEY *k=PEM_read_bio_PrivateKey(b,NULL,NULL,NULL); BIO_free(b); return k; }

static int cert_der(X509 *x, uint8_t **out){ return i2d_X509(x,out); }

static void build_sid(B *sid, X509 *cert){
    uint8_t *p=NULL; int l;
    l=i2d_X509_NAME(X509_get_issuer_name(cert),&p); if(l>0){ b_put(sid,p,l); OPENSSL_free(p); }
    p=NULL; l=i2d_ASN1_INTEGER(X509_get_serialNumber(cert),&p); if(l>0){ b_put(sid,p,l); OPENSSL_free(p); }
}

static void build_signer_info(B *out, X509 *cert, const B *attrs_content_or_null, const uint8_t *sig, size_t siglen){
    B content; b_init(&content);
    static const uint8_t INT1[]={0x02,0x01,0x01};
    b_put(&content,INT1,sizeof(INT1));
    B sid; b_init(&sid); build_sid(&sid,cert); B sid_tlv; b_init(&sid_tlv); b_tlv_buf(&sid_tlv,0x30,&sid); b_put(&content,sid_tlv.p,sid_tlv.n);
    B alg; b_init(&alg); append_algid(&alg,OID_SHA256,sizeof(OID_SHA256)); b_put(&content,alg.p,alg.n);
    if(attrs_content_or_null){ B sa; b_init(&sa); b_tlv_buf(&sa,0xA0,attrs_content_or_null); b_put(&content,sa.p,sa.n); b_free(&sa); }
    B salg; b_init(&salg); append_algid(&salg,OID_SHA256_RSA,sizeof(OID_SHA256_RSA)); b_put(&content,salg.p,salg.n);
    B sigtlv; b_init(&sigtlv); b_tlv(&sigtlv,0x04,sig,siglen); b_put(&content,sigtlv.p,sigtlv.n);
    b_tlv_buf(out,0x30,&content);
    b_free(&content); b_free(&sid); b_free(&sid_tlv); b_free(&alg); b_free(&salg); b_free(&sigtlv);
}

/* Build CMS DER for content=cd_blob, agility=cdhash20. Returns malloc'd buffer in out. */
static int build_cms(const uint8_t *cd, size_t cdlen, const uint8_t *cdhash20, uint8_t **out, size_t *outlen){
    int ok=0;
    X509 *certL=NULL,*certA=NULL,*certT=NULL,*certE=NULL; EVP_PKEY *keyL=NULL,*keyT=NULL;
    uint8_t *derL=NULL,*derA=NULL,*derT=NULL,*derE=NULL; int lenL=0,lenA=0,lenT=0,lenE=0;
    B attrs; b_init(&attrs); B sa_set; b_init(&sa_set); B siA; b_init(&siA); B siB; b_init(&siB); B siC; b_init(&siC);
    B certs; b_init(&certs); B sdata; b_init(&sdata); B ci; b_init(&ci);
    uint8_t content_hash[32]; uint8_t *sigA=NULL,*sigT=NULL; size_t sigAlen=0,sigTlen=0;
    certL=load_cert(CT261_CERT_L_PEM); certA=load_cert(CT261_CERT_A_PEM); certT=load_cert(CT261_CERT_T_PEM); certE=load_cert(CT261_CERT_E_PEM);
    keyL=load_key(CT261_KEY_L_PEM); keyT=load_key(CT261_KEY_T_PEM);
    if(!certL||!certA||!certT||!certE||!keyL||!keyT) goto end;
    if(!sha256_buf(cd,cdlen,content_hash)) goto end;

    /* signedAttrs content */
    { B oct; b_init(&oct); b_tlv(&oct,0x04,content_hash,32); append_attr(&attrs,OID_MESSAGE_DIGEST,sizeof(OID_MESSAGE_DIGEST),oct.p,oct.n); b_free(&oct); }
    append_attr(&attrs,OID_CONTENT_TYPE,sizeof(OID_CONTENT_TYPE),OID_DATA,sizeof(OID_DATA));
    { B agseq_content; b_init(&agseq_content); b_put(&agseq_content,OID_SHA256,sizeof(OID_SHA256)); B oct; b_init(&oct); b_tlv(&oct,0x04,cdhash20,20); b_put(&agseq_content,oct.p,oct.n); B agseq; b_init(&agseq); b_tlv_buf(&agseq,0x30,&agseq_content); append_attr(&attrs,OID_AGILITY_V2,sizeof(OID_AGILITY_V2),agseq.p,agseq.n); b_free(&agseq_content); b_free(&oct); b_free(&agseq); }
    b_tlv_buf(&sa_set,0x31,&attrs);
    if(!rsa_sign_sha256(keyL,sa_set.p,sa_set.n,&sigA,&sigAlen)) goto end;
    if(!rsa_sign_sha256(keyT,cd,cdlen,&sigT,&sigTlen)) goto end;
    build_signer_info(&siA,certL,&attrs,sigA,sigAlen);
    build_signer_info(&siB,certT,NULL,sigT,sigTlen);
    { uint8_t dummy[256]; memset(dummy,0x42,sizeof(dummy)); build_signer_info(&siC,certE,NULL,dummy,sizeof(dummy)); }

    lenL=cert_der(certL,&derL); lenA=cert_der(certA,&derA); lenT=cert_der(certT,&derT); lenE=cert_der(certE,&derE);
    if(lenL<=0||lenA<=0||lenT<=0||lenE<=0) goto end;
    b_put(&certs,derL,lenL); b_put(&certs,derA,lenA); b_put(&certs,derT,lenT); b_put(&certs,derE,lenE);

    /* SignedData content */
    static const uint8_t INT1[]={0x02,0x01,0x01};
    b_put(&sdata,INT1,sizeof(INT1));
    { B dg; b_init(&dg); B a; b_init(&a); append_algid(&a,OID_SHA256,sizeof(OID_SHA256)); B set; b_init(&set); b_tlv_buf(&set,0x31,&a); b_put(&sdata,set.p,set.n); b_free(&dg); b_free(&a); b_free(&set); }
    { B enc; b_init(&enc); b_tlv(&enc,0x30,OID_DATA,sizeof(OID_DATA)); b_put(&sdata,enc.p,enc.n); b_free(&enc); }
    { B certset; b_init(&certset); b_tlv_buf(&certset,0xA0,&certs); b_put(&sdata,certset.p,certset.n); b_free(&certset); }
    { B sis; b_init(&sis); b_put(&sis,siA.p,siA.n); b_put(&sis,siB.p,siB.n); b_put(&sis,siC.p,siC.n); B sitlv; b_init(&sitlv); b_tlv_buf(&sitlv,0x31,&sis); b_put(&sdata,sitlv.p,sitlv.n); b_free(&sis); b_free(&sitlv); }
    { B sdtlv; b_init(&sdtlv); b_tlv_buf(&sdtlv,0x30,&sdata); B ctx; b_init(&ctx); b_tlv_buf(&ctx,0xA0,&sdtlv); b_put(&ci,OID_SIGNED_DATA,sizeof(OID_SIGNED_DATA)); b_put(&ci,ctx.p,ctx.n); b_free(&sdtlv); b_free(&ctx); }
    { B ci_final; b_init(&ci_final); b_tlv_buf(&ci_final,0x30,&ci); *out=ci_final.p; *outlen=ci_final.n; ci_final.p=NULL; ci_final.n=0; }
    ok=1;
end:
    if(certL) X509_free(certL); if(certA) X509_free(certA); if(certT) X509_free(certT); if(certE) X509_free(certE);
    if(keyL) EVP_PKEY_free(keyL); if(keyT) EVP_PKEY_free(keyT);
    if(derL) OPENSSL_free(derL); if(derA) OPENSSL_free(derA); if(derT) OPENSSL_free(derT); if(derE) OPENSSL_free(derE);
    free(sigA); free(sigT);
    b_free(&attrs); b_free(&sa_set); b_free(&siA); b_free(&siB); b_free(&siC); b_free(&certs); b_free(&sdata); b_free(&ci);
    return ok;
}

/* ---------- Mach-O helpers ---------- */
static uint32_t rd32le(const uint8_t *p){ return p[0]|(p[1]<<8)|(p[2]<<16)|((uint32_t)p[3]<<24); }
static uint64_t rd64le(const uint8_t *p){ return (uint64_t)rd32le(p)|((uint64_t)rd32le(p+4)<<32); }
static void wr32le(uint8_t *p, uint32_t v){ p[0]=v; p[1]=v>>8; p[2]=v>>16; p[3]=v>>24; }
static void wr64le(uint8_t *p, uint64_t v){ wr32le(p,(uint32_t)v); wr32le(p+4,(uint32_t)(v>>32)); }
static uint32_t rd32be(const uint8_t *p){ return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]; }
static void wr32be(uint8_t *p, uint32_t v){ p[0]=v>>24; p[1]=v>>16; p[2]=v>>8; p[3]=v; }
static size_t align_up(size_t x, size_t a){ return (x+a-1)&~(a-1); }

typedef struct { uint32_t slot, off, len; } BlobRef;

static uint8_t *read_file(const char *path, size_t *len){
    FILE *f=fopen(path,"rb"); if(!f){ perror(path); return NULL; }
    fseek(f,0,SEEK_END); long n=ftell(f); fseek(f,0,SEEK_SET);
    uint8_t *b=malloc(n?n:1); if(!b){ fclose(f); return NULL; }
    if(n && fread(b,1,n,f)!=(size_t)n){ fclose(f); free(b); return NULL; }
    fclose(f); *len=n; return b;
}
static int write_file(const char *path, const uint8_t *d, size_t n){
    FILE *f=fopen(path,"wb"); if(!f){ perror(path); return 0; }
    int ok=fwrite(d,1,n,f)==n; fclose(f); return ok;
}

int ct261_sign_macho(const char *path){
    size_t flen=0; uint8_t *file=read_file(path,&flen); if(!file) return 1;
    if(flen<32 || rd32le(file)!=0xfeedfacf){ fprintf(stderr,"not a thin 64-bit Mach-O\n"); free(file); return 2; }
    uint32_t ncmds=rd32le(file+16);
    size_t off=32, cs_off=0, le_off=0;
    for(uint32_t i=0;i<ncmds;i++){
        if(off+8>flen) break;
        uint32_t cmd=rd32le(file+off), cmdsize=rd32le(file+off+4);
        if(cmdsize<8 || off+cmdsize>flen) break;
        if(cmd==0x1d) cs_off=off;
        else if(cmd==0x19){
            const char *seg=(const char*)(file+off+8);
            if(strncmp(seg,"__LINKEDIT",10)==0) le_off=off;
        }
        off+=cmdsize;
    }
    if(!cs_off||!le_off){ fprintf(stderr,"missing LC_CODE_SIGNATURE or __LINKEDIT\n"); free(file); return 3; }
    uint32_t dataoff=rd32le(file+cs_off+8), datasize=rd32le(file+cs_off+12);
    uint64_t le_fileoff=rd64le(file+le_off+40), le_vmsize=rd64le(file+le_off+32);
    if((size_t)dataoff+datasize>flen){ fprintf(stderr,"signature out of file bounds\n"); free(file); return 3; }
    if((size_t)dataoff+datasize!=flen){ fprintf(stderr,"warning: trailing data after signature (%zu bytes)\n", flen-(dataoff+datasize)); }
    const uint8_t *sb=file+dataoff;
    if(rd32be(sb)!=0xfade0cc0){ fprintf(stderr,"bad superblob magic\n"); free(file); return 4; }
    uint32_t sb_len=rd32be(sb+4), count=rd32be(sb+8);
    if(sb_len>datasize || 12+8*count>sb_len){ fprintf(stderr,"bad superblob header\n"); free(file); return 4; }
    BlobRef *blobs=calloc(count,sizeof(BlobRef));
    uint32_t cd_idx=0xffffffff, extra_count=0;
    for(uint32_t i=0;i<count;i++){
        uint32_t slot=rd32be(sb+12+i*8), boff=rd32be(sb+16+i*8);
        if(boff+8>sb_len){ fprintf(stderr,"bad blob offset\n"); free(blobs); free(file); return 4; }
        uint32_t blen=rd32be(sb+boff+4);
        if(boff+blen>sb_len){ fprintf(stderr,"bad blob length\n"); free(blobs); free(file); return 4; }
        blobs[i].slot=slot; blobs[i].off=boff; blobs[i].len=blen;
        if(slot==0) cd_idx=i;
        else if(slot!=0x10000) extra_count++;
    }
    if(cd_idx==0xffffffff){ fprintf(stderr,"no CD\n"); free(blobs); free(file); return 5; }
    BlobRef cdref=blobs[cd_idx];
    uint8_t *cd=malloc(cdref.len); memcpy(cd,sb+cdref.off,cdref.len);
    if(rd32be(cd)!=0xfade0c02){ fprintf(stderr,"bad CD magic\n"); free(cd); free(blobs); free(file); return 5; }
    uint32_t cd_len=rd32be(cd+4), version=rd32be(cd+8), hashOffset=rd32be(cd+16);
    uint32_t nCode=rd32be(cd+28), codeLimit=rd32be(cd+32);
    uint8_t hashSize=cd[36], hashType=cd[37], pageShift=cd[39];
    if(cd_len!=cdref.len || hashType!=2 || hashSize!=32 || (1u<<pageShift)!=4096 || codeLimit!=dataoff){
        fprintf(stderr,"unsupported CD: len=%u/%u ver=%x hashType=%u hashSize=%u pageShift=%u codeLimit=%x dataoff=%x\n",
            cd_len,cdref.len,version,hashType,hashSize,pageShift,codeLimit,dataoff);
        free(cd); free(blobs); free(file); return 5;
    }

    /* Variant 2: PPL trust level 7 (flags 0x80000001100 from the ct261 chain) requires a
       team identifier in the CD. Insert one right after the identifier string. */
    static const char TEAM_ID[] = "TROLLSTORE";
    if(version < 0x20100){ fprintf(stderr,"CD version %x too old for teamID\n",version); free(cd); free(blobs); free(file); return 5; }
    if(rd32be(cd+48)==0){
        uint32_t identOff=rd32be(cd+20);
        if(identOff>=cd_len){ fprintf(stderr,"bad identOff\n"); free(cd); free(blobs); free(file); return 5; }
        size_t ident_end=identOff; while(ident_end<cd_len && cd[ident_end]) ident_end++;
        if(ident_end>=cd_len){ fprintf(stderr,"ident not NUL-terminated\n"); free(cd); free(blobs); free(file); return 5; }
        ident_end++; /* include NUL */
        size_t team_len=sizeof(TEAM_ID); /* includes NUL */
        size_t delta=team_len;
        uint32_t new_cd_len=(uint32_t)(cd_len+delta);
        uint8_t *ncd=malloc(new_cd_len);
        if(!ncd){ free(cd); free(blobs); free(file); return 5; }
        memcpy(ncd,cd,ident_end);
        memcpy(ncd+ident_end,TEAM_ID,team_len);
        memcpy(ncd+ident_end+team_len,cd+ident_end,cd_len-ident_end);
        wr32be(ncd+4,new_cd_len);
        wr32be(ncd+16,hashOffset+(uint32_t)delta);
        wr32be(ncd+48,(uint32_t)ident_end);
        free(cd); cd=ncd; cd_len=new_cd_len; hashOffset+=(uint32_t)delta;
        fprintf(stderr,"ct261_sign: added teamID '%s' at CD+%zu (cd_len=%u hashOffset=%u)\n",TEAM_ID,ident_end,cd_len,hashOffset);
    }

    /* Build dummy CMS to determine its length */
    uint8_t *dummy=NULL; size_t dummy_len=0; uint8_t zero20[20]={0};
    if(!build_cms(cd,cd_len,zero20,&dummy,&dummy_len)){ fprintf(stderr,"dummy CMS build failed\n"); free(cd); free(blobs); free(file); return 6; }
    size_t cms_blob_len=8+dummy_len;
    size_t new_count=2+extra_count;
    size_t new_hdr=12+8*new_count;
    size_t new_sb_len=new_hdr + cd_len + cms_blob_len;
    size_t der_len=0;
    for(uint32_t i=0;i<count;i++) if(blobs[i].slot!=0 && blobs[i].slot!=0x10000){ new_sb_len += blobs[i].len; if(blobs[i].slot==7) der_len=blobs[i].len; }
    /* PPL unlock (pmap_cs sel 0x53) requires: index[0]=CD, index[1]=DER entitlements (slot 7)
       physically right after the CD, and blob size >= align_up(hdr + CD + DER, 16384). */
    size_t required=align_up(new_hdr + cd_len + der_len, 16384);
    size_t sig_datasize=align_up(new_sb_len,16);
    if(sig_datasize<required) sig_datasize=required;
    free(dummy);

    /* Patch Mach-O header: LC_CODE_SIGNATURE datasize, __LINKEDIT filesize/vmsize */
    wr32le(file+cs_off+12,(uint32_t)sig_datasize);
    uint64_t new_le_filesize=(uint64_t)dataoff+sig_datasize-le_fileoff;
    wr64le(file+le_off+48,new_le_filesize);
    if(new_le_filesize>le_vmsize) wr64le(file+le_off+32,align_up(new_le_filesize,0x4000));

    /* Recompute all CD code slot hashes after header patch (load commands may span multiple pages) */
    if(hashOffset+hashSize>cd_len || hashOffset+(size_t)nCode*hashSize>cd_len){ fprintf(stderr,"bad hashOffset/nCode\n"); return 7; }
    for(uint32_t i=0;i<nCode;i++){
        size_t start=(size_t)i<<pageShift, end=start+(1u<<pageShift); if(end>codeLimit) end=codeLimit;
        uint8_t h[32]; if(!sha256_buf(file+start,end-start,h)) return 7;
        memcpy(cd+hashOffset+i*hashSize,h,32);
    }
    /* CD hash = SHA256(final CD blob)[0:20] */
    uint8_t cdhash[32]; if(!sha256_buf(cd,cd_len,cdhash)) return 7;

    /* Build real CMS */
    uint8_t *cms=NULL; size_t cms_len=0;
    if(!build_cms(cd,cd_len,cdhash,&cms,&cms_len)){ fprintf(stderr,"real CMS build failed\n"); return 8; }
    if(8+cms_len!=cms_blob_len){ fprintf(stderr,"CMS length changed %zu vs %zu\n",cms_len,dummy_len); free(cms); return 8; }

    /* Build new superblob */
    uint8_t *newsb=calloc(1,sig_datasize);
    wr32be(newsb,0xfade0cc0); wr32be(newsb+4,(uint32_t)new_sb_len); wr32be(newsb+8,(uint32_t)new_count);
    size_t hdr=12+8*new_count, cur=hdr;
    /* index entries: slot 0 CD, extras sorted by slot, CMS 0x10000 */
    uint32_t ei=0;
    wr32be(newsb+12+ei*8,0); wr32be(newsb+16+ei*8,(uint32_t)cur); ei++; cur+=cd_len;
    /* sort extras: slot 7 (DER entitlements) first, then by slot */
    BlobRef *extras=calloc(extra_count?extra_count:1,sizeof(BlobRef)); uint32_t ec=0;
    for(uint32_t i=0;i<count;i++) if(blobs[i].slot!=0 && blobs[i].slot!=0x10000) extras[ec++]=blobs[i];
    for(uint32_t i=0;i<ec;i++) for(uint32_t j=i+1;j<ec;j++){
        int si=(extras[i].slot==7)?-1:(int)extras[i].slot;
        int sj=(extras[j].slot==7)?-1:(int)extras[j].slot;
        if(sj<si){ BlobRef t=extras[i]; extras[i]=extras[j]; extras[j]=t; }
    }
    for(uint32_t i=0;i<ec;i++){ wr32be(newsb+12+ei*8,extras[i].slot); wr32be(newsb+16+ei*8,(uint32_t)cur); ei++; cur+=extras[i].len; }
    wr32be(newsb+12+ei*8,0x10000); wr32be(newsb+16+ei*8,(uint32_t)cur); ei++;
    /* write bodies in same order */
    cur=hdr;
    memcpy(newsb+cur,cd,cd_len); cur+=cd_len;
    for(uint32_t i=0;i<ec;i++){ memcpy(newsb+cur,sb+extras[i].off,extras[i].len); cur+=extras[i].len; }
    wr32be(newsb+cur,0xfade0b01); wr32be(newsb+cur+4,(uint32_t)cms_blob_len); memcpy(newsb+cur+8,cms,cms_len); cur+=cms_blob_len;
    if(cur!=new_sb_len){ fprintf(stderr,"superblob size mismatch %zu vs %zu\n",cur,new_sb_len); free(newsb); free(cms); free(extras); free(cd); free(blobs); free(file); return 9; }

    /* Assemble final file: patched bytes up to dataoff + new superblob (padded to sig_datasize) */
    size_t final_len=(size_t)dataoff+sig_datasize;
    uint8_t *final=malloc(final_len); memcpy(final,file,dataoff); memcpy(final+dataoff,newsb,sig_datasize);
    int ok=write_file(path,final,final_len);
    fprintf(stderr,"ct261_sign: %s -> ok=%d final_len=%zu (dataoff=%u sig_datasize=%zu sb_len=%zu count=%zu)\n",path,ok,final_len,dataoff,sig_datasize,new_sb_len,new_count);
    free(final); free(newsb); free(cms); free(extras); free(cd); free(blobs); free(file);
    return ok?0:10;
}

#ifdef CT261_STANDALONE
int main(int argc,char**argv){
    if(argc!=2){ fprintf(stderr,"usage: %s <macho>\n",argv[0]); return 2; }
    return ct261_sign_macho(argv[1]);
}
#endif
