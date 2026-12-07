#pragma once

#include <filesystem>
#include <fstream>

static inline bool generateApplicationTlsFactory(ApplicationTlsVaultFactory& factory, String& failure, CryptoScheme scheme = CryptoScheme::ed25519)
{
  failure.clear();
  factory.scheme = uint8_t(scheme);
  factory.defaultLeafValidityDays = 15;

  X509 *rootCert = nullptr;
  EVP_PKEY *rootKey = nullptr;
  X509 *intermediateCert = nullptr;
  EVP_PKEY *intermediateKey = nullptr;

  VaultCertificateRequest rootRequest = {};
  rootRequest.type = CertificateType::root;
  rootRequest.scheme = scheme;
  generateCertificateAndKeys(rootRequest, nullptr, nullptr, rootCert, rootKey);

  VaultCertificateRequest intermediateRequest = {};
  intermediateRequest.type = CertificateType::intermediary;
  intermediateRequest.scheme = scheme;
  generateCertificateAndKeys(intermediateRequest, rootCert, rootKey, intermediateCert, intermediateKey);

  bool ok = (rootCert != nullptr) && (rootKey != nullptr) && (intermediateCert != nullptr) && (intermediateKey != nullptr) && VaultPem::x509ToPem(rootCert, factory.rootCertPem) && VaultPem::privateKeyToPem(rootKey, factory.rootKeyPem) && VaultPem::x509ToPem(intermediateCert, factory.intermediateCertPem) && VaultPem::privateKeyToPem(intermediateKey, factory.intermediateKeyPem);

  if (rootCert)
  {
    X509_free(rootCert);
  }
  if (rootKey)
  {
    EVP_PKEY_free(rootKey);
  }
  if (intermediateCert)
  {
    X509_free(intermediateCert);
  }
  if (intermediateKey)
  {
    EVP_PKEY_free(intermediateKey);
  }

  if (ok == false)
  {
    failure.assign("failed to generate application tls factory"_ctv);
  }

  return ok;
}

// Produces a local, staging-valid certbot lineage.  It is deliberately built
// from the test vault rather than an external ACME service.
static inline bool generateACMELineage(const std::filesystem::path& path,
                                       const Vector<String>& domains,
                                       String& certPem, String& keyPem,
                                       const Vector<IPAddress> *ipSans = nullptr,
                                       bool enableServerAuth = true,
                                       String *chainPem = nullptr,
                                       String *rootPem = nullptr)
{
  String failure = {};
  ApplicationTlsVaultFactory factory = {};
  factory.applicationID = 1;
  factory.factoryGeneration = 1;
  if (generateApplicationTlsFactory(factory, failure, CryptoScheme::p256) == false) return false;

  X509 *interCert = VaultPem::x509FromPem(factory.intermediateCertPem);
  EVP_PKEY *interKey = VaultPem::privateKeyFromPem(factory.intermediateKeyPem);
  X509 *leafCert = nullptr;
  EVP_PKEY *leafKey = nullptr;
  VaultCertificateRequest request = {};
  request.type = CertificateType::server;
  request.scheme = CryptoScheme::p256;
  request.subjectCommonName = domains.empty() ? "acme.example.com"_ctv : domains[0];
  request.enableServerAuth = enableServerAuth;
  generateCertificateAndKeys(request, interCert, interKey, leafCert, leafKey);

  Vector<IPAddress> noIPSans = {};
  bool ok = interCert != nullptr && interKey != nullptr && leafCert != nullptr && leafKey != nullptr &&
      brainAddCertificateSubjectAltNames(leafCert, domains, ipSans ? *ipSans : noIPSans) &&
      X509_gmtime_adj(X509_getm_notBefore(leafCert), 0) != nullptr &&
      X509_time_adj_ex(X509_getm_notAfter(leafCert), 90, 0, nullptr) != nullptr &&
      X509_sign(leafCert, interKey, EVP_sha256()) != 0 &&
      VaultPem::x509ToPem(leafCert, certPem) && VaultPem::privateKeyToPem(leafKey, keyPem);

  if (ok)
  {
    String chain = factory.intermediateCertPem;
    chain.append(factory.rootCertPem);
    if (chainPem) *chainPem = chain;
    if (rootPem) *rootPem = factory.rootCertPem;
    String fullchain = certPem;
    fullchain.append(chain);
    std::ofstream fullchainFile(path / "fullchain.pem", std::ios::binary | std::ios::trunc);
    std::ofstream keyFile(path / "privkey.pem", std::ios::binary | std::ios::trunc);
    if (!fullchainFile || !keyFile) ok = false;
    else
    {
      fullchainFile.write(reinterpret_cast<const char *>(fullchain.data()), std::streamsize(fullchain.size()));
      keyFile.write(reinterpret_cast<const char *>(keyPem.data()), std::streamsize(keyPem.size()));
      ok = bool(fullchainFile) && bool(keyFile);
    }
  }

  if (interCert) X509_free(interCert);
  if (interKey) EVP_PKEY_free(interKey);
  if (leafCert) X509_free(leafCert);
  if (leafKey) EVP_PKEY_free(leafKey);
  return ok;
}
