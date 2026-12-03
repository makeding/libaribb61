#pragma once
#include <optional>
#include <memory>
#include <mutex>
#include <asio.hpp>
#include "config.h"
#if defined(HAVE_PCSC_WINSCARD_H) || defined(__APPLE__)
#include <PCSC/wintypes.h>
#include <PCSC/winscard.h>
#else
#include <winscard.h>
#endif
#include "protocol.h"

class CasProxyClient {
public:
    CasProxyClient(const std::string& host, uint16_t port);
    LONG scardEstablishContext(DWORD dwScope, LPCVOID pvReserved1, LPCVOID pvReserved2, LPSCARDCONTEXT phContext);
    LONG scardReleaseContext(SCARDCONTEXT hContext);
    LONG scardListReaders(SCARDCONTEXT hContext, LPCSTR mszGroups, LPSTR mszReaders, LPDWORD pcchReaders);
    LONG scardConnect(SCARDCONTEXT hContext, LPCSTR szReader, DWORD dwShareMode, DWORD dwPreferredProtocols, LPSCARDHANDLE phCard, LPDWORD pdwActiveProtocol);
    LONG scardReconnect(SCARDHANDLE hCard, DWORD dwShareMode, DWORD dwPreferredProtocols, DWORD dwInitialization, LPDWORD pdwActiveProtocol);
    LONG scardDisconnect(SCARDHANDLE hCard, DWORD dwDisposition);
    LONG scardBeginTransaction(SCARDHANDLE hCard);
    LONG scardEndTransaction(SCARDHANDLE hCard, DWORD dwDisposition);
    LONG scardTransmit(SCARDHANDLE hCard, LPCSCARD_IO_REQUEST pioSendPci, LPCBYTE pbSendBuffer, DWORD cbSendLength, LPSCARD_IO_REQUEST pioRecvPci, LPBYTE pbRecvBuffer, LPDWORD pcbRecvLength);
    LONG scardGetAttrib(SCARDHANDLE hCard, DWORD dwAttrId, LPBYTE pbAttr, LPDWORD pcbAttrLen);
    LONG scardFreeMemory(SCARDCONTEXT hContext, LPCVOID pvMem);

private:
    static constexpr int kConnectionTimeoutMs = 5000;
    static constexpr int kRequestTimeoutMs = 5000;

    asio::awaitable<void> connect();
    asio::awaitable<void> exchange(const std::vector<uint8_t>& packet, uint32_t id,
                                   std::shared_ptr<casproxy::ResponseBase>& response);
    void run(asio::awaitable<void> operation, int timeoutMs, const char* timeoutError);
    std::shared_ptr<casproxy::ResponseBase> sendRequest(casproxy::RequestBase& res);

    asio::io_context io_context;
    std::mutex mutex;
    uint32_t packetId = 0;
    std::string host;
    uint16_t port;
    asio::ip::tcp::resolver resolver;
    asio::ip::tcp::socket socket;
};
