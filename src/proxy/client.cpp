// Vendored from dantto4k revision 141fd49cf674c9c9e3f3c770a20b3291ff292969.
#include "client.h"

CasProxyClient::CasProxyClient(const std::string& host, uint16_t port)
    : host(host), port(port), resolver(io_context), socket(io_context) {}

void CasProxyClient::run(asio::awaitable<void> operation, int timeoutMs, const char* timeoutError) {
    io_context.restart();
    asio::steady_timer timer(io_context, std::chrono::milliseconds(timeoutMs));
    asio::cancellation_signal cancel;
    bool timedOut = false;
    std::exception_ptr failure;

    timer.async_wait([&](const std::error_code& ec) {
        if (!ec) {
            timedOut = true;
            cancel.emit(asio::cancellation_type::terminal);
            resolver.cancel();
            asio::error_code ignored;
            socket.close(ignored);
        }
    });
    asio::co_spawn(io_context, std::move(operation),
        asio::bind_cancellation_slot(cancel.slot(), [&](std::exception_ptr error) {
            failure = error;
            timer.cancel();
        }));
    io_context.run();

    if (timedOut) {
        throw std::runtime_error(timeoutError);
    }
    if (failure) {
        asio::error_code ignored;
        socket.close(ignored);
        std::rethrow_exception(failure);
    }
}

asio::awaitable<void> CasProxyClient::connect() {
    auto endpoints = co_await resolver.async_resolve(host, std::to_string(port), asio::use_awaitable);
    co_await asio::async_connect(socket, endpoints, asio::use_awaitable);
}

asio::awaitable<void> CasProxyClient::exchange(const std::vector<uint8_t>& packet, uint32_t id,
                                             std::shared_ptr<casproxy::ResponseBase>& response) {
    co_await asio::async_write(socket, asio::buffer(packet), asio::use_awaitable);
    while (!response) {
        uint32_t length;
        co_await asio::async_read(socket, asio::buffer(&length, sizeof(length)), asio::use_awaitable);
        length = casproxy::swapEndian32(length);
        if (length > 100 * 1024) {
            throw std::runtime_error("CasProxyServer response exceeds maximum packet size");
        }

        std::vector<uint8_t> data(length);
        co_await asio::async_read(socket, asio::buffer(data), asio::use_awaitable);

        casproxy::StreamReader reader(data);
        uint32_t receivedId, resultCode, opcode;
        if (!reader.read(receivedId) || !reader.read(resultCode) || !reader.read(opcode) ||
            casproxy::swapEndian32(receivedId) != id) {
            continue;
        }
        auto result = casproxy::ResponseFactory::create(
            static_cast<casproxy::Opcode>(casproxy::swapEndian32(opcode)));
        if (result && result->unpack(id, casproxy::swapEndian32(resultCode), reader)) {
            response = std::move(result);
        }
    }
}

std::shared_ptr<casproxy::ResponseBase> CasProxyClient::sendRequest(casproxy::RequestBase& req) {
    // A request drives its own I/O to completion; closing the socket on failure
    // cannot leave subsequent requests waiting for a worker that has exited.
    std::lock_guard<std::mutex> lock(mutex);
    if (!socket.is_open()) {
        run(connect(), kConnectionTimeoutMs, "Timeout while connecting to CasProxyServer");
    }

    casproxy::StreamWriter writer;
    req.packetId = packetId++;
    req.pack(writer);

    const uint32_t length = casproxy::swapEndian32(static_cast<uint32_t>(writer.buffer.size()));
    std::vector<uint8_t> packet(sizeof(length) + writer.buffer.size());
    memcpy(packet.data(), &length, sizeof(length));
    memcpy(packet.data() + sizeof(length), writer.buffer.data(), writer.buffer.size());

    std::shared_ptr<casproxy::ResponseBase> response;
    run(exchange(packet, req.packetId, response), kRequestTimeoutMs, "Timeout while requesting CasProxyServer");
    return response;
}

LONG CasProxyClient::scardEstablishContext(DWORD dwScope, LPCVOID pvReserved1, LPCVOID pvReserved2, LPSCARDCONTEXT phContext) {
    casproxy::SCardEstablishContextRequest req;
    req.dwScope = dwScope;

    auto r = sendRequest(req);
    if (!r) {
        return SCARD_F_INTERNAL_ERROR;
    }

    auto res = std::dynamic_pointer_cast<casproxy::SCardEstablishContextResponse>(r);
    if (res->resultCode != 0) {
        throw std::runtime_error(std::string("CasProxyServer returned an error response"));
    }

    if (phContext) {
        *phContext = res->hContext;
    }

    return res->apiReturn;
}

LONG CasProxyClient::scardReleaseContext(SCARDCONTEXT hContext) {
    casproxy::SCardReleaseContextRequest req;
    req.hContext = hContext;

    auto r = sendRequest(req);
    if (!r) {
        return SCARD_F_INTERNAL_ERROR;
    }

    auto res = std::dynamic_pointer_cast<casproxy::SCardReleaseContextResponse>(r);
    if (res->resultCode != 0) {
        throw std::runtime_error(std::string("CasProxyServer returned an error response"));
    }

    return res->apiReturn;
}

LONG CasProxyClient::scardListReaders(SCARDCONTEXT hContext, LPCSTR mszGroups, LPSTR mszReaders, LPDWORD pcchReaders) {
    if (pcchReaders == nullptr) {
        return SCARD_E_INVALID_PARAMETER;
    }

#ifdef SCARD_AUTOALLOCATE
    if (*pcchReaders == SCARD_AUTOALLOCATE) {
        uint32_t readersLength = 0;
        {
            casproxy::SCardListReadersRequest req;
            req.hContext = hContext;
            if (mszGroups != nullptr) {
                req.groups = mszGroups;
            }

            req.readersLength = 0;
            auto r = sendRequest(req);
            if (!r) {
                return SCARD_F_INTERNAL_ERROR;
            }

            auto res = std::dynamic_pointer_cast<casproxy::SCardListReadersResponse>(r);
            if (res->resultCode != 0) {
                throw std::runtime_error(std::string("CasProxyServer returned an error response"));
            }

            if (res->apiReturn != SCARD_S_SUCCESS) {
                return res->apiReturn;
            }

            if (res->readersLength == 1) {
                *(LPSTR*)mszReaders = new char[1];
                (*(LPSTR*)mszReaders)[0] = 0;
                return res->apiReturn;
            }

            readersLength = res->readersLength;
        }

        {
            casproxy::SCardListReadersRequest req;
            req.hContext = hContext;
            if (mszGroups != nullptr) {
                req.groups = mszGroups;
            }
            req.readersLength = readersLength;

            auto r = sendRequest(req);
            if (!r) {
                return SCARD_F_INTERNAL_ERROR;
            }

            auto res = std::dynamic_pointer_cast<casproxy::SCardListReadersResponse>(r);
            if (res->resultCode != 0) {
                throw std::runtime_error(std::string("CasProxyServer returned an error response"));
            }

            if (res->apiReturn != SCARD_S_SUCCESS) {
                return res->apiReturn;
            }

            if (readersLength == 0) {
                return res->apiReturn;
            }

            *(LPSTR*)mszReaders = new char[res->readers.size()];
            memcpy(*(LPSTR*)mszReaders, res->readers.data(), res->readers.size());

            return res->apiReturn;
        }
    }
    else
#endif
    {
        casproxy::SCardListReadersRequest req;
        req.hContext = hContext;
        if (mszGroups != nullptr) {
            req.groups = mszGroups;
        }
        req.readersLength = *pcchReaders;

        auto r = sendRequest(req);
        if (!r) {
            return SCARD_F_INTERNAL_ERROR;
        }

        auto res = std::dynamic_pointer_cast<casproxy::SCardListReadersResponse>(r);
        if (res->resultCode != 0) {
            throw std::runtime_error(std::string("CasProxyServer returned an error response"));
        }

        if (mszReaders != nullptr) {
            memcpy(mszReaders, res->readers.data(), std::min(*pcchReaders, static_cast<DWORD>(res->readers.size())));
        }
        *pcchReaders = res->readersLength;

        return res->apiReturn;
    }

}

LONG CasProxyClient::scardConnect(SCARDCONTEXT hContext, LPCSTR szReader, DWORD dwShareMode, DWORD dwPreferredProtocols, LPSCARDHANDLE phCard, LPDWORD pdwActiveProtocol) {
    casproxy::SCardConnectRequest req;
    req.hContext = hContext;
    req.szReader = szReader;
    req.dwShareMode = dwShareMode;
    req.dwPreferredProtocols = dwPreferredProtocols;

    auto r = sendRequest(req);
    if (!r) {
        return SCARD_F_INTERNAL_ERROR;
    }

    auto res = std::dynamic_pointer_cast<casproxy::SCardConnectResponse>(r);
    if (res->resultCode != 0) {
        throw std::runtime_error(std::string("CasProxyServer returned an error response"));
    }

    if (phCard != nullptr) {
        *phCard = res->hCard;
    }
    if (pdwActiveProtocol != nullptr) {
        *pdwActiveProtocol = res->dwActiveProtocol;
    }

    return res->apiReturn;
}

LONG CasProxyClient::scardReconnect(SCARDHANDLE hCard, DWORD dwShareMode, DWORD dwPreferredProtocols, DWORD dwInitialization, LPDWORD pdwActiveProtocol) {
    casproxy::SCardReconnectRequest req;
    req.hCard = hCard;
    req.dwShareMode = dwShareMode;
    req.dwPreferredProtocols = dwPreferredProtocols;
    req.dwInitialization = dwInitialization;

    auto r = sendRequest(req);
    if (!r) {
        return SCARD_F_INTERNAL_ERROR;
    }

    auto res = std::dynamic_pointer_cast<casproxy::SCardReconnectResponse>(r);
    if (res->resultCode != 0) {
        throw std::runtime_error(std::string("CasProxyServer returned an error response"));
    }

    if (pdwActiveProtocol != nullptr) {
        *pdwActiveProtocol = res->dwActiveProtocol;
    }

    return res->apiReturn;
}

LONG CasProxyClient::scardDisconnect(SCARDHANDLE hCard, DWORD dwDisposition) {
    casproxy::SCardDisconnectRequest req;
    req.hCard = hCard;
    req.dwDisposition = dwDisposition;

    auto r = sendRequest(req);
    if (!r) {
        return SCARD_F_INTERNAL_ERROR;
    }

    auto res = std::dynamic_pointer_cast<casproxy::SCardDisconnectResponse>(r);
    if (res->resultCode != 0) {
        throw std::runtime_error(std::string("CasProxyServer returned an error response"));
    }

    return res->apiReturn;
}

LONG CasProxyClient::scardBeginTransaction(SCARDHANDLE hCard) {
    casproxy::SCardBeginTransactionRequest req;
    req.hCard = hCard;

    auto r = sendRequest(req);
    if (!r) {
        return SCARD_F_INTERNAL_ERROR;
    }

    auto res = std::dynamic_pointer_cast<casproxy::SCardBeginTransactionResponse>(r);
    if (res->resultCode != 0) {
        throw std::runtime_error(std::string("CasProxyServer returned an error response"));
    }

    return res->apiReturn;
}

LONG CasProxyClient::scardEndTransaction(SCARDHANDLE hCard, DWORD dwDisposition) {
    casproxy::SCardEndTransactionRequest req;
    req.hCard = hCard;
    req.dwDisposition = dwDisposition;

    auto r = sendRequest(req);
    if (!r) {
        return SCARD_F_INTERNAL_ERROR;
    }

    auto res = std::dynamic_pointer_cast<casproxy::SCardEndTransactionResponse>(r);
    if (res->resultCode != 0) {
        throw std::runtime_error(std::string("CasProxyServer returned an error response"));
    }

    return res->apiReturn;
}

LONG CasProxyClient::scardTransmit(SCARDHANDLE hCard, LPCSCARD_IO_REQUEST pioSendPci, LPCBYTE pbSendBuffer, DWORD cbSendLength, LPSCARD_IO_REQUEST pioRecvPci, LPBYTE pbRecvBuffer, LPDWORD pcbRecvLength) {
    casproxy::SCardTransmitRequest req;
    req.hCard = hCard;
    if (pioSendPci == nullptr) {
        req.sendPci = 3;
    }
    else {
        if (pioSendPci == SCARD_PCI_T1) {
            req.sendPci = 1;
        }
        else {
            return SCARD_F_INTERNAL_ERROR;
        }
    }

    req.sendBuffer = std::vector<uint8_t>((uint8_t*)pbSendBuffer, (uint8_t*)pbSendBuffer + cbSendLength);
    if (pioRecvPci == nullptr) {
        req.isRecvPciNull = true;
    }
    else {
        req.recvPciProtocol = pioRecvPci->dwProtocol;
        req.recvPciLength = pioRecvPci->cbPciLength;
    }

    req.recvLength = *pcbRecvLength;

    auto r = sendRequest(req);
    if (!r) {
        return SCARD_F_INTERNAL_ERROR;
    }

    auto res = std::dynamic_pointer_cast<casproxy::SCardTransmitResponse>(r);
    if (res->resultCode != 0) {
        throw std::runtime_error(std::string("CasProxyServer returned an error response"));
    }

    if (pbRecvBuffer != nullptr) {
        memcpy(pbRecvBuffer, res->recvBuffer.data(), std::min(*pcbRecvLength, static_cast<DWORD>(res->recvBuffer.size())));
    }

    *pcbRecvLength = res->recvLength;

    if (pioRecvPci != nullptr) {
        if (!res->isRecvPciNull) {
            pioRecvPci->dwProtocol = res->recvPciProtocol;
            pioRecvPci->cbPciLength = res->recvPciLength;
        }
    }

    return res->apiReturn;
}

LONG CasProxyClient::scardGetAttrib(SCARDHANDLE hCard, DWORD dwAttrId, LPBYTE pbAttr, LPDWORD pcbAttrLen) {
    casproxy::SCardGetAttribRequest req;
    req.hCard = hCard;
    req.dwAttrId = dwAttrId;
    req.attrLength = *pcbAttrLen;

    auto r = sendRequest(req);
    if (!r) {
        return SCARD_F_INTERNAL_ERROR;
    }

    auto res = std::dynamic_pointer_cast<casproxy::SCardGetAttribResponse>(r);
    if (res->resultCode != 0) {
        throw std::runtime_error(std::string("CasProxyServer returned an error response"));
    }

    if (pbAttr != nullptr) {
        memcpy(pbAttr, res->attrBuffer.data(), std::min(*pcbAttrLen, static_cast<DWORD>(res->attrBuffer.size())));
    }

    *pcbAttrLen = res->attrLength;

    return res->apiReturn;
}

LONG CasProxyClient::scardFreeMemory(SCARDCONTEXT hContext, LPCVOID pvMem) {
    delete[](char*)pvMem;
    return SCARD_S_SUCCESS;
}
