interface KnownRootCaEntry {
	subject: string;
	cn: string;
	ski: string | null;
	sha256: string | null;
	family: "ECDSA" | "RSA";
	curve: "prime256v1" | "secp384r1" | "secp521r1" | null;
	bits: number;
}

interface KnownMtcCosignerEntry {
	idPrefix: string;
	operatorName: string;
	role: "issuer" | "mirror";
}

/**
 * Chrome Quantum-resistant Root Store (CQRS) / Testing Store Cosigners
 * Source: https://www.gstatic.com/mtcs/cosigners/v1/cosigners.json & Cloudflare Phase 1 Bootstrap
 */
const KNOWN_MTC_COSIGNERS: readonly KnownMtcCosignerEntry[] = [
	{ idPrefix: "11129.11.99.3", operatorName: "Google Chrome / mtcs.dev", role: "issuer" },
	{ idPrefix: "11129.11.99.4", operatorName: "Google Chrome / mtcs.dev", role: "mirror" },
	{ idPrefix: "44363.48", operatorName: "Cloudflare", role: "issuer" },
	{ idPrefix: "44494.3.1", operatorName: "TrustAsia", role: "issuer" },
	{ idPrefix: "44494.3.2", operatorName: "TrustAsia", role: "mirror" },
	{ idPrefix: "52580.200109.2.1000", operatorName: "DigiCert, Inc.", role: "mirror" },
	{ idPrefix: "52580.200109.2", operatorName: "DigiCert, Inc.", role: "issuer" },
	{ idPrefix: "6449.5.2.1", operatorName: "Sectigo", role: "issuer" },
	{ idPrefix: "6449.5.2.2", operatorName: "Sectigo", role: "mirror" },
	{ idPrefix: "67775.1.1", operatorName: "NAVER Cloud Trust Services", role: "issuer" },
	{ idPrefix: "67775.1.2", operatorName: "NAVER Cloud Trust Services", role: "mirror" },
	{ idPrefix: "66252.128.0", operatorName: "Geomys", role: "mirror" },
	{ idPrefix: "66252.128", operatorName: "Geomys", role: "issuer" },
];

export function lookupMtcCosigner(cosignerId: string): KnownMtcCosignerEntry | null {
	for (const entry of KNOWN_MTC_COSIGNERS) {
		if (cosignerId === entry.idPrefix || cosignerId.startsWith(entry.idPrefix + ".")) {
			return entry;
		}
	}
	return null;
}

/**
 * Official Chrome Root Store Trust Anchors (extracted from Chromium `net/data/ssl/chrome_root_store/root_store.certs`)
 * plus widely-deployed cross-sign target roots (e.g., DigiCert Global Root CA, AAA Certificate Services, GTS Root R2/R3).
 */
const CHROME_ROOT_STORE: readonly KnownRootCaEntry[] = [
	{ subject: "C=IT, L=Milan, O=Actalis S.p.A./03358520967, CN=Actalis Authentication Root CA", cn: "Actalis Authentication Root CA", ski: "52d8883ac89f7866ed89f37b387094c9020236d0", sha256: "55926084ec963a64b96e2abe01ce0ba86a64fbfebcc7aab5afc155b37fd76066", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=US, O=Amazon, CN=Amazon Root CA 3", cn: "Amazon Root CA 3", ski: "abb6dbd7069e37ac3086079170c79cc419b178c0", sha256: "18ce6cfe7bf14e60b2e347b8dfe868cb31d02ebb3ada271569f50343b46db3a4", family: "ECDSA", curve: "prime256v1", bits: 256 },
	{ subject: "C=US, O=Amazon, CN=Amazon Root CA 2", cn: "Amazon Root CA 2", ski: "b00cf04c30f405580248fd33e552af4b84e36652", sha256: "1ba5b2aa8c65401a82960118f80bec4f62304d83cec4713a19c39c011ea46db4", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=US, O=Amazon, CN=Amazon Root CA 1", cn: "Amazon Root CA 1", ski: "8418cc8534ecbc0c94942e08599cc7b2104e0a08", sha256: "8ecde6884f3d87b1125ba31ac3fcb13d7016de7f57cc904fe1cb97c6ae98196e", family: "RSA", curve: null, bits: 2048 },
	{ subject: "C=US, O=Amazon, CN=Amazon Root CA 4", cn: "Amazon Root CA 4", ski: "d3ecc73a656ecce1da769a56fb9cf3866d57e581", sha256: "e35d28419ed02025cfa69038cd623962458da5c695fbdea3c22b0bfb25897092", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=PL, O=Unizeto Technologies S.A., OU=Certum Certification Authority, CN=Certum Trusted Network CA", cn: "Certum Trusted Network CA", ski: "0876cdcb07ff24f6c5cdedbb90bce284374675f7", sha256: "5c58468d55f58e497e743982d2b50010b6d165374acf83a7d4a32db768c4408e", family: "RSA", curve: null, bits: 2048 },
	{ subject: "C=ES, CN=Autoridad de Certificacion Firmaprofesional CIF A62634068", cn: "Autoridad de Certificacion Firmaprofesional CIF A62634068", ski: "65cdebab351e003e7ed574c01cb473470e1a642f", sha256: "57de0583efd2b26e0361da99da9df4648def7ee8441c3b728afa9bcde0f9b26a", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=RO, O=CERTSIGN SA, OU=certSIGN ROOT CA G2", cn: "certSIGN ROOT CA G2", ski: "82212d66c6d7a0e015ebce4c0977c4609e546e03", sha256: "657cfe2fa73faa38462571f332a2363a46fce7020951710702cdfbb6eeda3305", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=CN, O=China Financial Certification Authority, CN=CFCA EV ROOT", cn: "CFCA EV ROOT", ski: "e3fe2dfd28d00bb5bab6a2c4bf06aa058c93fb2f", sha256: "5cc3d78e4e1d5e45547a04e6873e64f90cf9536d1ccc2ef800f355c4c5fd70fd", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=DE, O=D-Trust GmbH, CN=D-TRUST Root Class 3 CA 2 2009", cn: "D-TRUST Root Class 3 CA 2 2009", ski: "fdda14c49f30de21bd1e4239fcab632349e0f184", sha256: "49e7a442acf0ea6287050054b52564b650e4f49e42e348d6aa38e039e957b1c1", family: "RSA", curve: null, bits: 2048 },
	{ subject: "C=DE, O=D-Trust GmbH, CN=D-TRUST Root Class 3 CA 2 EV 2009", cn: "D-TRUST Root Class 3 CA 2 EV 2009", ski: "d3948a4c62132a192eccaf728a7d36d79a1cdc67", sha256: "eec5496b988ce98625b934092eec2908bed0b0f316c2d4730c84eaf1f3d34881", family: "RSA", curve: null, bits: 2048 },
	{ subject: "C=DE, O=T-Systems Enterprise Services GmbH, OU=T-Systems Trust Center, CN=T-TeleSec GlobalRoot Class 2", cn: "T-TeleSec GlobalRoot Class 2", ski: "bf5920360079a0a0226b8cd5f261d2b82ccb824a", sha256: "91e2f5788d5810eba7ba58737de1548a8ecacd014598bc0b143e041b17052552", family: "RSA", curve: null, bits: 2048 },
	{ subject: "C=DE, O=T-Systems Enterprise Services GmbH, OU=T-Systems Trust Center, CN=T-TeleSec GlobalRoot Class 3", cn: "T-TeleSec GlobalRoot Class 3", ski: "b503f7763b61826a12aa1853eb032194bffececa", sha256: "fd73dad31c644ff1b43bef0ccdda96710b9cd9875eca7e31707af3e96d522bbd", family: "RSA", curve: null, bits: 2048 },
	{ subject: "C=US, O=DigiCert Inc, OU=www.digicert.com, CN=DigiCert Global Root G3", cn: "DigiCert Global Root G3", ski: "b3db48a4f9a1c5d8ae3641cc1163696229bc4bc6", sha256: "31ad6648f8104138c738f39ea4320133393e3a18cc02296ef97c2ac9ef6731d0", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=US, O=DigiCert Inc, OU=www.digicert.com, CN=DigiCert Global Root G2", cn: "DigiCert Global Root G2", ski: "4e2254201895e6e36ee60ffafab912ed06178f39", sha256: "cb3ccbb76031e5e0138f8dd39a23f9de47ffc35e43c1144cea27d46a5ab1cb5f", family: "RSA", curve: null, bits: 2048 },
	{ subject: "C=US, O=DigiCert Inc, OU=www.digicert.com, CN=DigiCert Global Root CA", cn: "DigiCert Global Root CA", ski: "03de503556d14cbb66f0a3e21b1bc397b23dd155", sha256: "4348a0e9444c78cb265e058d5e8944b4d84f9662bd26db257f8934a443c70161", family: "RSA", curve: null, bits: 2048 },
	{ subject: "C=SK, L=Bratislava, O=Disig a.s., CN=CA Disig Root R2", cn: "CA Disig Root R2", ski: "b599f8afb094f5e320d60aadce4e56a42e6e42ed", sha256: "e23d4a036d7b70e9f595b1422079d2b91edfbb1fb651a0633eaa8a9dc5f80703", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=IN, OU=emSign PKI, O=eMudhra Technologies Limited, CN=emSign Root CA - G1", cn: "emSign Root CA - G1", ski: "fbef0d869eb0e3dda9b9f121177f3efcf0772b1a", sha256: "40f6af0346a99aa1cd1d555a4e9cce62c7f9634603ee406615833dc8c8d00367", family: "RSA", curve: null, bits: 2048 },
	{ subject: "C=CN, O=GUANG DONG CERTIFICATE AUTHORITY CO.,LTD., CN=GDCA TrustAUTH R5 ROOT", cn: "GDCA TrustAUTH R5 ROOT", ski: "e2c9409f4dcee89aa17ccf0e3f65c529886a1951", sha256: "bfff8fd04433487d6a8aa60c1a29767a9fc2bbb05e420f713a13b992891d3893", family: "RSA", curve: null, bits: 4096 },
	{ subject: "OU=GlobalSign ECC Root CA - R5, O=GlobalSign, CN=GlobalSign", cn: "GlobalSign ECC Root CA - R5", ski: "3de629489bea07ca21444a26de6eded283d09f59", sha256: "179fbc148a3dd00fd24ea13458cc43bfa7f59c8182d783a513f6ebec100c8924", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "OU=GlobalSign Root CA - R6, O=GlobalSign, CN=GlobalSign", cn: "GlobalSign Root CA - R6", ski: "ae6c05a39313e2a2e7e2d71cd6c7f07fc86753a0", sha256: "2cabeafe37d06ca22aba7391c0033d25982952c453647349763a3ab5ad6ccf69", family: "RSA", curve: null, bits: 4096 },
	{ subject: "OU=GlobalSign Root CA - R3, O=GlobalSign, CN=GlobalSign", cn: "GlobalSign Root CA - R3", ski: "8ff04b7fa82e4524ae4d50fa639a8bdee2dd1bbc", sha256: "cbb522d7b7f127ad6a0113865bdf1cd4102e7d0759af635a7cf4720dc963c53b", family: "RSA", curve: null, bits: 2048 },
	{ subject: "C=BE, O=GlobalSign nv-sa, OU=Root CA, CN=GlobalSign Root CA", cn: "GlobalSign Root CA", ski: "607b661a450d97ca89502f7d04cd34a8ffcbd44c", sha256: "ebd41040e4bb3ec742c9e381d31ef2a41a48b6685c96e7cef3c1df6cd4331c99", family: "RSA", curve: null, bits: 2048 },
	{ subject: "C=US, ST=Arizona, L=Scottsdale, O=Starfield Technologies, Inc., CN=Starfield Root Certificate Authority - G2", cn: "Starfield Root Certificate Authority - G2", ski: "7c0c321fa7d9307fc47d68a362a8a1ceab075b27", sha256: "2ce1cb0bf9d2f9e102993fbe215152c3b2dd0cabde1c68e5319b839154dbb7f5", family: "RSA", curve: null, bits: 2048 },
	{ subject: "C=US, ST=Arizona, L=Scottsdale, O=GoDaddy.com, Inc., CN=Go Daddy Root Certificate Authority - G2", cn: "Go Daddy Root Certificate Authority - G2", ski: "3a9a8507106728b6eff6bd05416e20c194da0fde", sha256: "45140b3247eb9cc8c5b4f0d7b53091f73292089e6e5a63e2749dd3aca9198eda", family: "RSA", curve: null, bits: 2048 },
	{ subject: "C=US, O=Google Trust Services LLC, CN=GTS Root R1", cn: "GTS Root R1", ski: "e4af2b26711a2b4827852f52662ceff08913713e", sha256: "d947432abde7b7fa90fc2e6b59101b1280e0e1c7e4e40fa3c6887fff57a7f4cf", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=US, O=Google Trust Services LLC, CN=GTS Root R2", cn: "GTS Root R2", ski: "a13b37a048fa9b775b4475516728140b914f526d", sha256: "8d25cd97229dbf70356bda4eb3cc734031e24cf00fafcfd32dc76eb5841c7ea8", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=US, O=Google Trust Services LLC, CN=GTS Root R3", cn: "GTS Root R3", ski: "3128498f8b2b60f8f71f0f62d50a52777a58d23b", sha256: "30d0895a9a448a262091635522d1f52010b5867acae12c78ef958fd4f4389f2f", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=US, O=Google Trust Services LLC, CN=GTS Root R4", cn: "GTS Root R4", ski: "804cd6eb74ff4936a3d5d8fcb53ec56af0941d8c", sha256: "349dfa4058c5e263123b398ae795573c4e1313c83fe68f93556cd5e8031b3c7d", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "OU=GlobalSign ECC Root CA - R4, O=GlobalSign, CN=GlobalSign", cn: "GlobalSign ECC Root CA - R4", ski: "54b07bad45b8e2407ffb0a6efbbe33c93ca384d5", sha256: "b085d70b964f191a73e4af0d54ae7a0e07aafdaf9b71dd0862138ab7325a24a2", family: "ECDSA", curve: "prime256v1", bits: 256 },
	{ subject: "C=HK, ST=Hong Kong, L=Hong Kong, O=Hongkong Post, CN=Hongkong Post Root CA 3", cn: "Hongkong Post Root CA 3", ski: "179dcd1e8bd6392b70d35cd4a0b81fb000fcc561", sha256: "5a2fc03f0c83b090bbfa40604b0988446c7636183df9846e17101a447fb8efd6", family: "RSA", curve: null, bits: 4096 },
	{ subject: "CN=ACCVRAIZ1, OU=PKIACCV, O=ACCV, C=ES", cn: "ACCVRAIZ1", ski: "d287b4e3df37279355f656ea81e536cc8c1e3fbd", sha256: "9a6ec012e1a7da9dbe34194d478ad7c0db1822fb071df12981496ed104384113", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=ES, O=FNMT-RCM, OU=AC RAIZ FNMT-RCM", cn: "AC RAIZ FNMT-RCM", ski: "f77dc5fdc4e89a1b7764a7f51da0ccbf87609a6d", sha256: "ebc5570c29018c4d67b1aa127baf12f703b4611ebc17b7dab5573894179b93fa", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=TR, L=Gebze - Kocaeli, O=Turkiye Bilimsel ve Teknolojik Arastirma Kurumu - TUBITAK, OU=Kamu Sertifikasyon Merkezi - Kamu SM, CN=TUBITAK Kamu SM SSL Kok Sertifikasi - Surum 1", cn: "TUBITAK Kamu SM SSL Kok Sertifikasi - Surum 1", ski: "653fc78a86c63cdd3c545c35f83aed520c4757c8", sha256: "46edc3689046d53a453fb3104ab80dcaec658b2660ea1629dd7e867990648716", family: "RSA", curve: null, bits: 2048 },
	{ subject: "C=US, O=IdenTrust, CN=IdenTrust Commercial Root CA 1", cn: "IdenTrust Commercial Root CA 1", ski: "ed4419c0d3f0068beea47bbe42e72654c88e3676", sha256: "5d56499be4d2e08bcfcad08a3e38723d50503bde706948e42f55603019e528ae", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=US, O=Internet Security Research Group, CN=ISRG Root X1", cn: "ISRG Root X1", ski: "79b459e67bb6e5e40173800888c81a58f6e99b6e", sha256: "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=ES, O=IZENPE S.A., CN=Izenpe.com", cn: "Izenpe.com", ski: "1d1c650ea8f2257bb491cfe4b1b1e6bd55746c05", sha256: "2530cc8e98321502bad96f9b1fba1b099e2d299e0f4548bb914f363bc0d4531f", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=PL, O=Krajowa Izba Rozliczeniowa S.A., CN=SZAFIR ROOT CA2", cn: "SZAFIR ROOT CA2", ski: "2e16a94a18b5cbccf56f50f3235ff85de7acf0c8", sha256: "a1339d33281a0b56e557d3d32b1ce7f9367eb094bd5fa72a7e5004c8ded7cafe", family: "RSA", curve: null, bits: 2048 },
	{ subject: "C=HU, L=Budapest, O=Microsec Ltd., CN=Microsec e-Szigno Root CA 2009, emailAddress=info@e-szigno.hu", cn: "Microsec e-Szigno Root CA 2009", ski: "cb0fc6df4243cc3dcbb54823a11a7aa62abb3468", sha256: "3c5f81fea5fab82c64bfa2eaecafcde8e077fc8620a7cae537163df36edbf378", family: "RSA", curve: null, bits: 2048 },
	{ subject: "C=HU, L=Budapest, O=Microsec Ltd., organizationIdentifier=VATHU-23584497, CN=e-Szigno Root CA 2017", cn: "e-Szigno Root CA 2017", ski: "87111508d1aac1780cb1afcec6c990efbf3004c0", sha256: "beb00b30839b9bc32c32e4447905950641f26421b15ed089198b518ae2ea1b99", family: "ECDSA", curve: "prime256v1", bits: 256 },
	{ subject: "C=US, O=Microsoft Corporation, CN=Microsoft ECC Root Certificate Authority 2017", cn: "Microsoft ECC Root Certificate Authority 2017", ski: "c8cb997270520cf8e6beb20457292acf4210ed35", sha256: "358df39d764af9e1b766e9c972df352ee15cfac227af6ad1d70e8e4a6edcba02", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=US, O=Microsoft Corporation, CN=Microsoft RSA Root Certificate Authority 2017", cn: "Microsoft RSA Root Certificate Authority 2017", ski: "09cb597f86b2708f1ac339e3c0d9e9bfbb4db223", sha256: "c741f70f4b2a8d88bf2e71c14122ef53ef10eba0cfa5e64cfa20f418853073e0", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=CH, O=WISeKey, OU=OISTE Foundation Endorsed, CN=OISTE WISeKey Global Root GB CA", cn: "OISTE WISeKey Global Root GB CA", ski: "350fc836635ee2a3ecf93b6615ce5152e3919a3d", sha256: "6b9c08e86eb0f767cfad65cd98b62149e5494a67f5845e7bd1ed019f27b86bd6", family: "RSA", curve: null, bits: 2048 },
	{ subject: "C=CH, O=WISeKey, OU=OISTE Foundation Endorsed, CN=OISTE WISeKey Global Root GC CA", cn: "OISTE WISeKey Global Root GC CA", ski: "488714ace3c39e90603ad7ca89eed3ad8cb45066", sha256: "8560f91c3624daba9570b5fea0dbe36ff11a8323be9486854fb3f34a5571198d", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=BM, O=QuoVadis Limited, CN=QuoVadis Root CA 3 G3", cn: "QuoVadis Root CA 3 G3", ski: "c617d0bca8ea0243f21b06995d2b9020b9d79ce4", sha256: "88ef81de202eb018452e43f864725cea5fbd1fc2d9d205730709c5d8b8690f46", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=BM, O=QuoVadis Limited, CN=QuoVadis Root CA 2 G3", cn: "QuoVadis Root CA 2 G3", ski: "ede76f765abf60ec495bc6a577bb7216719bc43d", sha256: "8fe4fb0af93a4d0d67db0bebb23e37c71bf325dcbcdd240ea04daf58b47e1840", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=JP, O=SECOM Trust Systems CO.,LTD., OU=Security Communication RootCA2", cn: "Security Communication RootCA2", ski: "0a85a9776505987c4081f80f972c38f10aec3ccf", sha256: "513b2cecb810d4cde5dd85391adfc6c2dd60d87bb736d2b521484aa47a0ebef6", family: "RSA", curve: null, bits: 2048 },
	{ subject: "C=GB, ST=Greater Manchester, L=Salford, O=COMODO CA Limited, CN=COMODO ECC Certification Authority", cn: "COMODO ECC Certification Authority", ski: "7571a7194819bc9d9dea4147df94c4487799d379", sha256: "1793927a0614549789adce2f8f34f7f0b66d0f3ae3a3b84d21ec15dbba4fadc7", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=GB, ST=Greater Manchester, L=Salford, O=Comodo CA Limited, CN=AAA Certificate Services", cn: "AAA Certificate Services", ski: "a0110a233e96f107ece2af29ef82a757d030a4b4", sha256: "d7a7a0fb5d7e2731d771e9484ebcdef71d5f0c3e0a2948782bc83ee0ea699ef4", family: "RSA", curve: null, bits: 2048 },
	{ subject: "C=US, ST=New Jersey, L=Jersey City, O=The USERTRUST Network, CN=USERTrust ECC Certification Authority", cn: "USERTrust ECC Certification Authority", ski: "3ae10986d4cf19c29676744976dce035c663639a", sha256: "4ff460d54b9c86dabfbcfc5712e0400d2bed3fbc4d4fbdaa86e06adcd2a9ad7a", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=GB, ST=Greater Manchester, L=Salford, O=COMODO CA Limited, CN=COMODO RSA Certification Authority", cn: "COMODO RSA Certification Authority", ski: "bbaf7e023dfaa6f13c848eadee3898ecd93232d4", sha256: "52f0e1c4e58ec629291b60317f074671b85d7ea80d5b07273463534b32b40234", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=US, ST=New Jersey, L=Jersey City, O=The USERTRUST Network, CN=USERTrust RSA Certification Authority", cn: "USERTrust RSA Certification Authority", ski: "5379bf5aaa2b4acf5480e1d89bc09df2b20366cb", sha256: "e793c9b02fd8aa13e21c31228accb08119643b749c898964b1746d46c3d4cbd2", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=CN, O=UniTrust, CN=UCA Global G2 Root", cn: "UCA Global G2 Root", ski: "81c48cccf5e430ffa50c085f8c1567217401dfdf", sha256: "9bea11c976fe014764c1be56a6f914b5a560317abd9988393382e5161aa0493c", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=CN, O=UniTrust, CN=UCA Extended Validation Root", cn: "UCA Extended Validation Root", ski: "d9743ae4303d0df712dc7e5a059f1e349af7e114", sha256: "d43af9b35473755c9684fc06d7d8cb70ee5c28e773fb294eb41ee71722924d24", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=US, ST=Texas, L=Houston, O=SSL Corporation, CN=SSL.com EV Root Certification Authority ECC", cn: "SSL.com EV Root Certification Authority ECC", ski: "5bca5ee5ded281aacda82d6451b6d9729b97e64f", sha256: "22a2c1f7bded704cc1e701b5f408c310880fe956b5de2a4a44f99c873a25a7c8", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=US, ST=Texas, L=Houston, O=SSL Corporation, CN=SSL.com EV Root Certification Authority RSA R2", cn: "SSL.com EV Root Certification Authority RSA R2", ski: "f960bbd4e3d534f6b8f5068025a773db4669a89e", sha256: "2e7bf16cc22485a7bbe2aa8696750761b0ae39be3b2fe9d0cc6d4ef73491425c", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=US, ST=Texas, L=Houston, O=SSL Corporation, CN=SSL.com Root Certification Authority ECC", cn: "SSL.com Root Certification Authority ECC", ski: "82d1857330e73504d38e0292fbe5a4d1c421e8cd", sha256: "3417bb06cc6007da1b961c920b8ab4ce3fad820e4aa30b9acbc4a74ebdcebc65", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=US, ST=Texas, L=Houston, O=SSL Corporation, CN=SSL.com Root Certification Authority RSA", cn: "SSL.com Root Certification Authority RSA", ski: "dd040907a2f57a7d5253129295ee3880250da659", sha256: "85666a562ee0be5ce925c1d8890a6f76a87ec16d4d7d5f29ea7419cf20123b69", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=TW, O=TAIWAN-CA, OU=Root CA, CN=TWCA Global Root CA", cn: "TWCA Global Root CA", ski: null, sha256: "59769007f7685d0fcd50872f9f95d5755a5b2b457d81f3692b610a98672f0e1b", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=PL, O=Asseco Data Systems S.A., OU=Certum Certification Authority, CN=Certum EC-384 CA", cn: "Certum EC-384 CA", ski: "8d06667424763af389f7bcd6bd477d2fbc105f4b", sha256: "6b328085625318aa50d173c98d8bda09d57e27413d114cf787a0f5d06c030cf6", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=PL, O=Asseco Data Systems S.A., OU=Certum Certification Authority, CN=Certum Trusted Root CA", cn: "Certum Trusted Root CA", ski: "8cfb1c75bc02d39f4e2e48d9f96054aac4b34ffa", sha256: "fe7696573855773e37a95e7ad4d9cc96c30157c15d31765ba9b15704e1ae78fd", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=DE, O=D-Trust GmbH, CN=D-TRUST BR Root CA 1 2020", cn: "D-TRUST BR Root CA 1 2020", ski: "739110abff55b35a7c0925d5b2ba08a06bab1f6d", sha256: "e59aaa816009c22bff5b25bad37df306f049797c1f81d85ab089e657bd8f0044", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=DE, O=D-Trust GmbH, CN=D-TRUST EV Root CA 1 2020", cn: "D-TRUST EV Root CA 1 2020", ski: "7f100116373aa428e450f8a4f7ec6b32b6fee98b", sha256: "08170d1aa36453901a2f959245e347db0c8d37abaabc56b81aa100dc958970db", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=BE, O=GlobalSign nv-sa, CN=GlobalSign Root E46", cn: "GlobalSign Root E46", ski: "310a908fb6c69dd2444b80b5a2e61fb1124f1b95", sha256: "cbb9c44d84b8043e1050ea31a69f514955d7bfd2e2c6b49301019ad61d9f5058", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=BE, O=GlobalSign nv-sa, CN=GlobalSign Root R46", cn: "GlobalSign Root R46", ski: "035cab738187a8ccb0a6d594e2369649ff05992c", sha256: "4fa3126d8d3a11d1c4855a4f807cbad6cf919d3a5a88b03bea2c6372d93c40c9", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=GR, O=Hellenic Academic and Research Institutions CA, CN=HARICA TLS ECC Root CA 2021", cn: "HARICA TLS ECC Root CA 2021", ski: "c91b538112fe04d516d1aabc9a6fb7a095196eca", sha256: "3f99cc474acfce4dfed58794665e478d1547739f2e780f1bb4ca9b133097d401", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=GR, O=Hellenic Academic and Research Institutions CA, CN=HARICA TLS RSA Root CA 2021", cn: "HARICA TLS RSA Root CA 2021", ski: "0a4823a660a4920a33ea935bc557ea254dbd12ee", sha256: "d95d0e8eda79525bf9beb11b14d2100d3294985f0c62d9fabd9cd999eccb7b1d", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=US, O=Internet Security Research Group, CN=ISRG Root X2", cn: "ISRG Root X2", ski: "7c4296aede4b483bfa92f89e8ccf6d8ba9723795", sha256: "69729b8e15a86efc177a57afb7171dfc64add28c2fca8cf1507e34453ccb1470", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=KR, O=NAVER BUSINESS PLATFORM Corp., CN=NAVER Global Root Certification Authority", cn: "NAVER Global Root Certification Authority", ski: "d29f88dfa1cd2cbdecf53b0101933327b2eb604b", sha256: "88f438dcf8ffd1fa8f429115ffe5f82ae1e06e0c70c375faad717b34a49e7265", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=FI, O=Telia Finland Oyj, CN=Telia Root CA v2", cn: "Telia Root CA v2", ski: "72ace43379aa4587f6fdac1d9ed6c72f86d82439", sha256: "242b69742fcb1e5b2abf98898b94572187544e5b4d9911786573621f6a74b82c", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=US, O=DigiCert, Inc., CN=DigiCert TLS ECC P384 Root G5", cn: "DigiCert TLS ECC P384 Root G5", ski: "c151455059ab3ee72c5afa2022120780887c116a", sha256: "018e13f0772532cf809bd1b17281867283fc48c6e13be9c69812854a490c1b05", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=US, O=DigiCert, Inc., CN=DigiCert TLS RSA4096 Root G5", cn: "DigiCert TLS RSA4096 Root G5", ski: "51331ced3640af17d325cd6968f2af4e233eb341", sha256: "371a00dc0533b3721a7eeb40e8419e70799d2b0a0f2c1d80693165f7cec4ad75", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=US, O=Certainly, CN=Certainly Root E1", cn: "Certainly Root E1", ski: "f32818cb6475ee292aebedae23583885ebc82207", sha256: "b4585f22e4ac756a4e8612a1361c5d9d031a93fd84febb778fa3068b0fc42dc2", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=US, O=Certainly, CN=Certainly Root R1", cn: "Certainly Root R1", ski: "e0aa3f258d9f445cc13ae82eae774c843e670cf4", sha256: "77b82cd8644c4305f7acc5cb156b45675004033d51c60c6202a8e0c33467d3a0", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=ES, O=FNMT-RCM, OU=Ceres, organizationIdentifier=VATES-Q2826004J, CN=AC RAIZ FNMT-RCM SERVIDORES SEGUROS", cn: "AC RAIZ FNMT-RCM SERVIDORES SEGUROS", ski: "01b92fefbf118660f24fd0416eab731fe7d26e49", sha256: "554153b13d2cf9ddb753bfbe1a4e0ae08d0aa4187058fe60a2b862b2e4b87bcb", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "serialNumber=G63287510, C=ES, O=ANF Autoridad de Certificacion, OU=ANF CA Raiz, CN=ANF Secure Server Root CA", cn: "ANF Secure Server Root CA", ski: "9c5fd06c63a35f93ca939808ad8c87a52c5cc137", sha256: "fb8fec759169b9106b1e511644c618c51304373f6c0643088d8beffd1b997599", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=JP, O=SECOM Trust Systems CO.,LTD., CN=Security Communication ECC RootCA1", cn: "Security Communication ECC RootCA1", ski: "861ce7fe2da54a8b08fe2811fabea366f860592f", sha256: "e74fbda55bd564c473a36b441aa799c8a68e077440e8288b9fa1e50e4bbaca11", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=TN, O=Agence Nationale de Certification Electronique, CN=TunTrust Root CA", cn: "TunTrust Root CA", ski: "069a9b1f537df1f5a4c8d3863ea17359b4f74421", sha256: "2e44102ab58cb85419451c8e19d9acf3662cafbc614b6a53960a30f7d0e2eb41", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=CN, O=iTrusChina Co.,Ltd., CN=vTrus ECC Root CA", cn: "vTrus ECC Root CA", ski: "9839cdbed8b28cf7b2abe1ad24af7b7ca1db1fcf", sha256: "30fbba2c32238e2a98547af97931e550428b9b3f1c8eeb6633dcfa86c5b27dd3", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=CN, O=iTrusChina Co.,Ltd., CN=vTrus Root CA", cn: "vTrus Root CA", ski: "54627063f1758443588ed11620b1c6ac1abcf689", sha256: "8a71de6559336f426c26e53880d00d88a18da4c6a91f0dcb6194e206c5c96387", family: "RSA", curve: null, bits: 4096 },
	{ subject: "CN=Atos TrustedRoot Root CA ECC TLS 2021, O=Atos, C=DE", cn: "Atos TrustedRoot Root CA ECC TLS 2021", ski: "762825d67de0669a7a09b26a3b8e33d736d34fa2", sha256: "b2fae53e14ccd7ab9212064701ae279c1d8988facb775fa8a008914e663988a8", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "CN=Atos TrustedRoot Root CA RSA TLS 2021, O=Atos, C=DE", cn: "Atos TrustedRoot Root CA RSA TLS 2021", ski: "744999d1ffb47a684575c37eb4dcccce3933da08", sha256: "81a9088ea59fb364c548a6f85559099b6f0405efbf18e5324ec9f457ba00112f", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=GB, O=Sectigo Limited, CN=Sectigo Public Server Authentication Root E46", cn: "Sectigo Public Server Authentication Root E46", ski: "d122da4c59f14b5f2638aa9dd6eeeb0dc3fba961", sha256: "c90f26f0fb1b4018b22227519b5ca2b53e2ca5b3be5cf18efe1bef47380c5383", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=GB, O=Sectigo Limited, CN=Sectigo Public Server Authentication Root R46", cn: "Sectigo Public Server Authentication Root R46", ski: "5673586495f9921ab0122a046279a14015882149", sha256: "7bb647a62aeeac88bf257aa522d01ffea395e0ab45c73f93f65654ec38f25a06", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=US, O=SSL Corporation, CN=SSL.com TLS ECC Root CA 2022", cn: "SSL.com TLS ECC Root CA 2022", ski: "898f2fa3e82ba014547bf356b8265f67380b9cd0", sha256: "c32ffd9f46f936d16c3673990959434b9ad60aafbb9e7cf33654f144cc1ba143", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=US, O=SSL Corporation, CN=SSL.com TLS RSA Root CA 2022", cn: "SSL.com TLS RSA Root CA 2022", ski: "fb2e37eee3847a272ecd1935b1337cffd44442b9", sha256: "8faf7d2e2cb4709bb8e0b33666bf75a5dd45b5de480f8ea8d4bfe6bebc17f2ed", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=TW, O=TAIWAN-CA, OU=Root CA, CN=TWCA CYBER Root CA", cn: "TWCA CYBER Root CA", ski: "9d8561147cc1626f9768e44f3740e1ade00d5637", sha256: "3f63bb2814be174ec8b6439cf08d6d56f0b7c405883a5648a334424d6b3ec558", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=CN, O=TrustAsia Technologies, Inc., CN=TrustAsia TLS ECC Root CA", cn: "TrustAsia TLS ECC Root CA", ski: "2c8553bbb143cd32ea9ea387fea298a8a693e910", sha256: "c0076b9ef0531fb1a656d67c4ebe97cd5dbaa41ef44598acc2489878c92d8711", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=CN, O=TrustAsia Technologies, Inc., CN=TrustAsia TLS RSA Root CA", cn: "TrustAsia TLS RSA Root CA", ski: "b80791795c06f446fd7b59ca5a2691a7452bf853", sha256: "06c08d7dafd876971eb1124fe67f847ec0c7a158d3ea53cbe940e2ea9791f4c3", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=CH, O=SwissSign AG, CN=SwissSign RSA TLS Root CA 2022 - 1", cn: "SwissSign RSA TLS Root CA 2022 - 1", ski: "6f8e628b9343b0e140f6a7c3fdf10fb80f1538a5", sha256: "193144f431e0fddb740717d4de926a571133884b4360d30e272913cbe660ce41", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=DE, O=D-Trust GmbH, CN=D-TRUST BR Root CA 2 2023", cn: "D-TRUST BR Root CA 2 2023", ski: "6790f0d6deb518d546297e5cabf89e08bc649510", sha256: "0552e6f83fdf65e8fa9670e666df28a4e21340b510cbe52566f97c4fb94b2bd1", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=DE, O=D-Trust GmbH, CN=D-TRUST EV Root CA 2 2023", cn: "D-TRUST EV Root CA 2 2023", ski: "aafc91101b87915f16b9bf4f4b915e001cb13280", sha256: "8e8221b2e7d4007836a1672f0dcc299c33bc07d316f132fa1a206d587150f1ce", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=DE, O=Deutsche Telekom Security GmbH, CN=Telekom Security TLS ECC Root 2020", cn: "Telekom Security TLS ECC Root 2020", ski: "e372cc6e959947b1e6b3614cd1cbabe3bacdde9f", sha256: "578af4ded0853f4e5998db4aeaf9cbea8d945f60b620a38d1a3c13b2bc7ba8e1", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=DE, O=Deutsche Telekom Security GmbH, CN=Telekom Security TLS RSA Root 2023", cn: "Telekom Security TLS RSA Root 2023", ski: "b6a797823d74859bf73c9f939a957975528c6d47", sha256: "efc65cadbb59adb6efe84da22311b35624b71b3b1ea0da8b6655174ec8978646", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=HU, L=Budapest, O=Microsec Ltd., organizationIdentifier=VATHU-23584497, CN=e-Szigno TLS Root CA 2023", cn: "e-Szigno TLS Root CA 2023", ski: "598402625a4678f55ddc8f0a102823dcd5d6fb45", sha256: "b49141502d00663d740f2e7ec340c52800962666121a36d09cf7dd2b90384fb4", family: "ECDSA", curve: "secp521r1", bits: 521 },
	{ subject: "C=CH, O=OISTE Foundation, CN=OISTE Server Root ECC G1", cn: "OISTE Server Root ECC G1", ski: "374d8865cffc3d8ad5a3f149c04e0c106f42b49c", sha256: "eec997c0c30f216f7e3b8b307d2bae42412d753fc8219dafd1520b2572850f49", family: "ECDSA", curve: "secp384r1", bits: 384 },
	{ subject: "C=CH, O=OISTE Foundation, CN=OISTE Server Root RSA G1", cn: "OISTE Server Root RSA G1", ski: "f2c9c10f0d6300bbec450e4a1fb5b1b336cd0e8d", sha256: "9ae36232a5189ffddb353dfd26520c015395d22777dac59db57b98c089a651e6", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=US, O=DigiCert Inc, OU=www.digicert.com, CN=DigiCert Trusted Root G4", cn: "DigiCert Trusted Root G4", ski: "ecd7e382d2715d644cdf2e673fe7ba98ae1c0f4f", sha256: "552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988", family: "RSA", curve: null, bits: 4096 },
	{ subject: "C=US, O=DigiCert Inc, OU=www.digicert.com, CN=DigiCert Assured ID Root G2", cn: "DigiCert Assured ID Root G2", ski: "cec34ab99955f2b8db60bfa97ebd56b59736a7d6", sha256: "7d05ebb682339f8c9451ee094eebfefa7953a114edb2f44949452fab7d2fc185", family: "RSA", curve: null, bits: 2048 },
	{ subject: "C=US, O=DigiCert Inc, OU=www.digicert.com, CN=DigiCert Assured ID Root G3", cn: "DigiCert Assured ID Root G3", ski: "cbd0bda9e1980551a14d37a28379ce8d1d2ae484", sha256: "7e37cb8b4c47090cab36551ba6f45db840680fba166a952db100717f43053fc2", family: "ECDSA", curve: "secp384r1", bits: 384 },
];

const ROOT_BY_SKI = new Map<string, KnownRootCaEntry>();
const ROOT_BY_NORMALIZED_DN = new Map<string, KnownRootCaEntry>();

function normalizeDnKey(dn: string): string {
	return dn
		.split(",")
		.map((s) => s.trim().toLowerCase())
		.filter(Boolean)
		.sort()
		.join("|");
}

for (const entry of CHROME_ROOT_STORE) {
	if (entry.ski) {
		ROOT_BY_SKI.set(entry.ski.toLowerCase(), entry);
	}
	ROOT_BY_NORMALIZED_DN.set(normalizeDnKey(entry.subject), entry);
}

/**
 * Look up an omitted Root CA in the Chrome Root Store by Authority Key Identifier (first)
 * or order-normalized Issuer Distinguished Name (second).
 */
export function lookupChromeRootCa(
	issuerDn: string,
	authorityKeyIdentifier: string | null,
): KnownRootCaEntry | null {
	if (authorityKeyIdentifier) {
		const bySki = ROOT_BY_SKI.get(authorityKeyIdentifier.toLowerCase());
		if (bySki) return bySki;
	}
	return ROOT_BY_NORMALIZED_DN.get(normalizeDnKey(issuerDn)) ?? null;
}
