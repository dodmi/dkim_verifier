/*
 * certTools.jsm.js
 *
 * Version: 2026-11-28
 *
 * Copyright (c) 2026 dodmi
 *
 * This software is licensed under the terms of the MIT License.
 *
 * The above copyright and license notice shall be
 * included in all copies or substantial portions of the Software.
 */

// options for ESLint
/* global Components, Services, atob */
/* global Logging, stringEqual, encodeSVGtoBase64 */
/* exported EXPORTED_SYMBOLS, getHash, getFingerprint, getEndEntitityCert, getRootCACert, getBimiHashData, getBimiSVGData, getAlternativeDomainNames, getLogoTypeData, convertB64CerttoPEM, convertPEMtoB64Cert, convertPEMtoB64CertArray, createNSIX509CertObj, createRSAX509CertObj, testBIMICert, testPEMformat, testValidity */

"use strict";

var EXPORTED_SYMBOLS = [
	"getHash",
	"getFingerprint",
	"getEndEntitityCert",
	"getRootCACert",
	"getBimiHashData",
	"getBimiSVGData",
	"getAlternativeDomainNames",
	"getLogoTypeData",

	"convertPEMtoB64CertArray",
	"convertPEMtoB64Cert",
	"convertB64CerttoPEM",

	"createRSAX509CertObj",
	"createNSIX509CertObj",

	"testBIMICert",
	"testValidity",
	"testPEMformat"
];

// @ts-expect-error
const Cc = Components.classes;
// @ts-expect-error
const Ci = Components.interfaces;
// @ts-expect-error
const Cu = Components.utils;

Cu.import("resource://gre/modules/Services.jsm");

Cu.import("resource://dkim_verifier/logging.jsm.js");
Cu.import("resource://dkim_verifier/helper.jsm.js");

var RSA = {};
RSA.navigator = {};
RSA.navigator.appName = "Netscape";
Services.scriptloader.loadSubScript("resource://dkim_verifier_3p/jsbn/jsbn.js", RSA, "UTF-8");
Services.scriptloader.loadSubScript("resource://dkim_verifier_3p/jsbn/jsbn2.js", RSA, "UTF-8");
Services.scriptloader.loadSubScript("resource://dkim_verifier_3p/jsbn/base64.js", RSA, "UTF-8");
Services.scriptloader.loadSubScript("resource://dkim_verifier_3p/jsbn/base64.js", RSA, "UTF-8");
Services.scriptloader.loadSubScript("resource://dkim_verifier_3p/rsasign/base64x-1.1.js", RSA, "UTF-8");
Services.scriptloader.loadSubScript("resource://dkim_verifier_3p/rsasign/asn1-1.0.js", RSA, "UTF-8");
Services.scriptloader.loadSubScript("resource://dkim_verifier_3p/rsasign/asn1hex-1.1.js", RSA, "UTF-8");
Services.scriptloader.loadSubScript("resource://dkim_verifier_3p/rsasign/asn1x509-1.0.js", RSA, "UTF-8");
Services.scriptloader.loadSubScript("resource://dkim_verifier_3p/rsasign/x509-1.1.js", RSA, "UTF-8");

// @ts-expect-error
const log = Logging.getLogger("CERTTOOLS");

/**
 * Computes the hash for a given string value and using algorithm and returns the hex value
 *
 * @param {String} str a value
 * @param {String} hashAlgorithm: "md2", "md5", "sha1", "sha256", "sha384", "sha512"
 * @param {String} outputFormat: "bin", "hex", "b64"
 * @returns {String}
 * @throws {Error}
 */
let getHash = function(str, hashAlgorithm, outputFormat) {
	/*
	 * Converts a string to an array bytes
	 * characters >255 have their hi-byte silently ignored.
	 */
	function rstr2byteArray(str) {
		const res = new Array(str.length);
		for (let i = 0; i < str.length; i++) {
			res[i] = str.charCodeAt(i) & 0xFF;
		}
		return res;
	}

	// return the two-digit hexadecimal code for a byte
	function toHexString(charCode) {
		return ("0" + charCode.toString(16)).slice(-2);
	}

	const hasher = Components.classes["@mozilla.org/security/hash;1"].createInstance(Components.interfaces.nsICryptoHash);
	hasher.initWithString(hashAlgorithm);
	const data = rstr2byteArray(str);
	hasher.update(data, data.length);

	switch (outputFormat) {
		case "bin":
			return hasher.finish(false);
		case "hex":
			// true for base-64, false for binary data output
			var hash = hasher.finish(false);
			// convert the binary hash data to a hex string.
			hash = hash.split("").map(e => toHexString(e.charCodeAt(0))).join("");
			return hash;
		case "b64":
			// true for base-64, false for binary data output
			return hasher.finish(true);
		default:
			throw new Error("unsupported hash output selected");
	}
};

/**
 * Takes a Base64 encoded cert, returns the certificates fingerprint
 *
 * @param {String} certString
 * @returns {String}
 */
let getFingerprint = function(certString) {
	const b64Cert = testPEMformat(certString) ? convertPEMtoB64Cert(certString) : certString;
	let rawFP = getHash(atob(b64Cert), "sha256", "hex");
	rawFP = rawFP.toUpperCase();
	let fingerprint = "";
	for (let i=0; i < rawFP.length; i++) {
		if (i>0 && i%2 === 0) { fingerprint += ":"; }
		fingerprint += rawFP[i];
	}
	return fingerprint;
};

/**
 * Takes a cert string, returns true, if it PEM certificate headers and footers, else false
 *
 * @param {String} certString
 * @returns {Boolean}
 */
let testPEMformat = function(certString) {
	return certString.match(/-----BEGIN [A-Z0-9 ]+-----/) !== null
			&& certString.match(/-----END [A-Z0-9 ]+-----/) !== null;
};

/**
 * Takes a PEM cert (also chain) string and returns an array of cleaned Base64 certificate strings (one for each certificate)
 * PEM: Base64 encoded certificate(s) with
 * -----BEGIN CERTIFICATE----- / -----END CERTIFICATE----- marker
 *
 * @param {String} certString PEM cert(s) string
 * @returns {String[]} Array of Base64 encoded certificate strings
 */
let convertPEMtoB64CertArray = function(certString) {
	if (!certString) { return []; }
	let dataStart = certString.match(/-----BEGIN [A-Z0-9 ]+-----/);
	if (dataStart === null || dataStart.index === undefined) { return []; }
	certString = certString.substring(dataStart.index);
	certString = certString.replace(/-----BEGIN [A-Z0-9 ]+-----/g, '----');
	certString = certString.replace(/-----END [A-Z0-9 ]+-----/g, '----');
	certString = certString.replace(/\s+/g, '');
	const res = [];
	for (const cert of certString.split('----')) {
		if (cert.trim()) {
			res.push(cert);
		}
	}
	return res;
};

/**
 * Takes a PEM cert string and returns a stripped Base64 string
 * PEM: Base64 encoded certificate(s) with
 * -----BEGIN CERTIFICATE----- / -----END CERTIFICATE----- marker
 *
 * @param {String} certString PEM cert(s) string
 * @returns {String} Base64 encoded certificate string
 */
let convertPEMtoB64Cert = function(certString) {
	return convertPEMtoB64CertArray(certString)[0];
};

/**
 * Checks and sanitizes a certificate input string and creates a X509 cert object for rsasign
 *
 * @param {String} certString
 * @returns {Object|undefined}
 */
let createRSAX509CertObj = function(certString) {
	const b64Cert = !testPEMformat(certString) ? convertB64CerttoPEM(certString) : certString;
	const certObj = new RSA.X509();
	try {
		certObj.readCertPEM(b64Cert);
	} catch (error) {
		log.error("The certificate data is corrupt", error);
		return undefined;
	}
	return certObj;
};

/**
 * Checks and sanitizes a certificate input string and creates a X509 cert object of type nsIX509Cert
 *
 * @param {String} certString
 * @returns {Object|undefined}
 */
let createNSIX509CertObj = function(certString) {
	const certDB = Cc["@mozilla.org/security/x509certdb;1"].getService(Ci.nsIX509CertDB);
	const b64Cert = testPEMformat(certString) ? convertPEMtoB64Cert(certString) : certString;
	let certObj;
	try {
		certObj = certDB.constructX509FromBase64(b64Cert);
	} catch (error) {
		log.error("The certificate data is corrupt", error);
		return undefined;
	}
	return certObj;
};

/**
 * Takes a Bas64 cert string and returns PEM string
 * PEM: Base64 encoded certificate with
 * -----BEGIN CERTIFICATE----- / -----END CERTIFICATE----- marker
 *
 * @param {String} certString Base64 cert String
 * @returns {String} PEM cert String
 */
let convertB64CerttoPEM = function(certString) {
	if (testPEMformat(certString)) { return certString; }
	let wrappedString = "-----BEGIN CERTIFICATE-----\n";
	while (certString.length >= 64) {
		wrappedString += certString.substring(0, 64) + "\n";
		certString = certString.substring(64);
	}
	if (certString.length > 0) { wrappedString += certString + "\n"; }
	wrappedString += "-----END CERTIFICATE-----\n";
	return wrappedString;
};

/**
 * Takes an array of B64 encoded certs and returns the end entity certificate
 *
 * @param {String[]} certArray
 * @returns {String|null}
 */
let getEndEntitityCert = function(certArray) {
	for (const cert of certArray) {
		let certObj = createNSIX509CertObj(cert);
		// an end entity is not a CA
		// @ts-expect-error
		if (certObj && certObj.certType !== Ci.nsIX509Cert.CA_CERT) {
			return cert;
		}
	}
	return null;
};

/**
 * Takes an array of B64 encoded certs and returns the ROOT ca certificate (if included)
 *
 * @param {String[]} certArray
 * @returns {String|null}
 */
let getRootCACert = function(certArray) {
	for (const cert of certArray) {
		let certObj = createNSIX509CertObj(cert);
		// an end entity is not a CA, a root CA is self signed
		if (certObj
			// @ts-expect-error
			&& certObj.certType === Ci.nsIX509Cert.CA_CERT
			&& certObj.issuerName === certObj.subjectName) {
			return cert;
		}
	}
	return null;
};

/**
 * Takes a Base64 cert and a domain name and checks, if the cert is a BIMI cert for this domain
 *
 * @param {String} bimiCert
 * @param {String} domain
 * @returns {Boolean}
 */
let testBIMICert = function(bimiCert, domain) {
	const BIMI_KEY_USAGE_OID = "1.3.6.1.5.5.7.3.31";
	const BIMI_LOGOTYPE_OID = "1.3.6.1.5.5.7.1.12";
	const BIMI_TYPE_OID = "1.3.6.1.4.1.53087.1.13";
	// we need a certificate as stripped PEM (Base64 cert string)
	const certObj = createRSAX509CertObj(bimiCert);
	if (!certObj) { return false; }
	let isBIMI = false;
	let isValidForDomain = false;
	// Check for ExtendedKeyUsage => BIMI
	for (const ext of certObj.getExtExtKeyUsage().array) {
		if (stringEqual(ext, BIMI_KEY_USAGE_OID)) {
			isBIMI = true;
			break;
		}
	}
	// Get Common Name and BIMI logo Type
	let cn = certObj.getSubject().array.filter(el => stringEqual(el[0].type, "CN"));
	if (cn) { cn = cn[0][0].value; }
	let type = certObj.getSubject().array.filter(el => stringEqual(el[0].type, BIMI_TYPE_OID));
	if (type) { type = type[0][0].value; }
	if (isBIMI && type && certObj.getCriticalExtV(BIMI_LOGOTYPE_OID)) {
		// The certificate has the correct extendedKeyUsage and contains the needed information
		log.debug(`Certificate "${cn}" is a valid BIMI certificate of type ${type} and contains logo information`);
	} else {
		isBIMI = false;
	}
	// Check domain is in SAN field
	for (const altName of certObj.getExtSubjectAltName().array) {
		let dnsDomain = altName.dns;
		let testDomain = domain;
		// *. means just one level in certificates
		if (dnsDomain.startsWith("*.")) {
			dnsDomain = dnsDomain.substring(2);
			testDomain = testDomain.substring(testDomain.indexOf(".") + 1);
		}
		if (stringEqual(dnsDomain, testDomain)) {
			isValidForDomain = true;
			break;
		}
	}
	if (!isBIMI) {
		log.debug(`Certificate "${cn}" is not a BIMI certificate`);
	}
	if (!isValidForDomain) {
		log.debug(`Certificate "${cn}" is not valid for domain ${domain}`);
	}
	return isBIMI && isValidForDomain;
};

/**
 * Extracts all alternative domains from the certificate
 *
 * @param {String} bimiCert
 * @returns {String[]}
 */
let getAlternativeDomainNames = function(bimiCert) {
	const certObj = createRSAX509CertObj(bimiCert);
	if (!certObj) { return []; }
	let san = [];
	for (const altName of certObj.getExtSubjectAltName().array) {
		san.push(altName.dns.toLowerCase());
	}
	return san;
};

/**
 * Returns the logotype data of a BIMI cert
 *
	 * For information about the Logotype extension, look at
 * See https://datatracker.ietf.org/doc/html/rfc3709.html
 *
 * @param {String} bimiCert
 * @returns {Object|undefined} LogoTypeData
 */
 let getLogoTypeData = function(bimiCert) {
	const BIMI_LOGOTYPE_OID = "1.3.6.1.5.5.7.1.12";
	const certObj = createRSAX509CertObj(bimiCert);
	if (!certObj) { return undefined; }
	let logoExtHex = certObj.getCriticalExtV(BIMI_LOGOTYPE_OID);
	if (!logoExtHex) { return undefined; }
	const logoExt = RSA.ASN1HEX.parse(logoExtHex[0]);
	// Check, if we have direct embedded logo information
	if (logoExt.seq[0].tag.tag.toLowerCase() !== "a2" || // subjectLogo
		logoExt.seq[0].tag.obj.tag.tag.toLowerCase() !== "a0") { // direct LogotypeData
		return undefined;
	}
	// path to the logo information
	return logoExt.seq[0].tag.obj.tag.obj.seq[0]; // image data
};

/**
 * Extracts embedded SVG images from BIMI certs
 *
 * For information about the Logotype extension, look at
 * See https://datatracker.ietf.org/doc/html/rfc3709.html
 *
 * @param {String} bimiCert
 * @returns {String[]}
 */
let getBimiSVGData = function(bimiCert) {
	const logotypeDataSets = getLogoTypeData(bimiCert);
	if (!logotypeDataSets) { return []; }
	let svgImgs = [];
	try {
		// loop through all image sets here
		for (const resourceSet of logotypeDataSets.seq) {
			for (const resource of resourceSet.seq) {
				if (resource.seq && resource.seq[0].ia5str) {
					let imageData = resource.seq[0].ia5str.str;
					// remove data:image/svg+xml;base64,
					imageData = imageData.substring(imageData.indexOf("64,")+3);
					let b64SVG = encodeSVGtoBase64(imageData);
					if (b64SVG) { svgImgs.push(b64SVG); }
				}
			}
		}
	} catch (error) {
		log.debug("Logotype structure of certificate is not supported");
	}
	return svgImgs;
};

/**
 * Extracts embedded BIMI control hashes from BIMI certs
 *
 * For information about the Logotype extension, look at
 * See https://datatracker.ietf.org/doc/html/rfc3709.html
 *
 * @param {String} bimiCert
 * @returns {HashData[]}
 */
let getBimiHashData = function(bimiCert) {
	const logotypeDataSets = getLogoTypeData(bimiCert);
	if (!logotypeDataSets) { return []; }
	let hashObj = [];
	try {
		// loop through all image sets here
		for (const resourceSet of logotypeDataSets.seq) {
			for (const resource of resourceSet.seq) {
				if (resource.seq && resource.seq[0].seq) {
					let algo = resource.seq[0].seq[0].seq[0].oid;
					let hash = resource.seq[0].seq[1].octstr.hex;
					log.debug("Found logo hash in certificate");
					hashObj.push({algo: algo, hash: hash});
				}
			}
		}
	} catch (error) {
		log.debug("Logotype structure of certificate is not supported");
	}
	return hashObj;
};

/**
 * Takes a cert array and checks,
 * - if it's a certificate chain, which ends at a trusted CA
 * - if the current time is in the validity period
 * - WARNING: We don't do any revocation checks
 *
 * Remark: Native Thunderbird mechanisms don't work, as they check validity depending on keyUsage
 * and the BIMI OID 1.3.6.1.5.5.7.3.31 is unknown to Thunderbird, so it will always fail
 *
 * @param {String[]} certArray array with Base64 cert strings
 * @param {String[]} caCerts array with Base64 cert strings for trusted CAs
 * @returns {Boolean} true if the certificate chain is deemed valid and trusted
 */
let testValidity = function testValidity(certArray, caCerts) {
	const caCertArray = [];
	const certChainArray = [];
	const now = Date.now() * 1000;
	try {
		// Load certificate chain into memory
		for (const cert of certArray) {
			const b64Cert = testPEMformat(cert) ? convertPEMtoB64Cert(cert) : cert;
			const certObj = createNSIX509CertObj(b64Cert);
			// is any certificate expired => fail
			if (!certObj || certObj.validity.notAfter < now || certObj.validity.notBefore > now) {
				log.debug(`${certObj.commonName} is expired: ${certObj.validity.notBeforeLocalTime} - ${certObj.validity.notAfterLocalTime}`);
				return false;
			}
			certChainArray.push(certObj);
		}
		// Load trusted CAs into memory
		for (const cert of caCerts) {
			const certObj = createNSIX509CertObj(cert);
			if (certObj) { caCertArray.push(certObj); }
		}
	} catch (error) {
		log.error("Error creating certificate objects from B64 certificate strings");
		return false;
	}

	let endEntity = getEndEntitityCert(certArray);
	// endEntity === null should never happen in a PKI scenario, as it means any cert is a CA
	endEntity = endEntity ? endEntity : certArray[0];
	let endEntityObj = createNSIX509CertObj(endEntity);
	if (!endEntityObj) { return false; }
	const certChain = endEntityObj.getChain().enumerate();
	let topCert;
	// find the root CA
	while (certChain.hasMoreElements()) { topCert = certChain.getNext(); }
	topCert = topCert.QueryInterface(Ci.nsIX509Cert);
	if (topCert.validity.notAfter < now || topCert.validity.notBefore > now) {
		// the most top cert of the chain (probably the root CA cert) is expired
		log.debug(`${topCert.commonName} is expired: ${topCert.validity.notBeforeLocalTime} - ${topCert.validity.notAfterLocalTime}`);
		return false;
	}
	let isTrusted = false;
	for (const cert of caCertArray) {
		// check if the rootCert is in the trusted list
		if (stringEqual(cert.sha256Fingerprint, topCert.sha256Fingerprint)) {
			log.debug(`Trusted Certificate: ${cert.commonName} >> ${certChainArray[0].commonName}`);
			isTrusted = true;
			break;
		}
	}
	if (!isTrusted) {
		log.debug(`Issuing CA ${topCert.issuerCommonName} / ${topCert.sha256Fingerprint} is NOT TRUSTED!`);
	}
	return isTrusted;
};