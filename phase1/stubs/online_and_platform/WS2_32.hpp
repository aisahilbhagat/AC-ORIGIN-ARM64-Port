// Auto-generated Phase 1 no-op ABI skeletons. Do not edit by hand.
// Module: WS2_32.dll
// Bucket: ONLINE_AND_PLATFORM
// ABI note: argument/return types are intentionally opaque. Replace with
// recovered signatures in Phase 2; calling-convention compatibility is x64 SysV/MS-x64.
#ifndef REA_PHASE1_STUB_WS2_32_HPP
#define REA_PHASE1_STUB_WS2_32_HPP

#include <cstdint>

extern "C" {
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492EA8
std::uintptr_t WSACleanup(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x126508
std::uintptr_t WSACreateEvent(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x126578
std::uintptr_t WSAEnumNetworkEvents(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x126500
std::uintptr_t WSAEventSelect(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492E58
std::uintptr_t WSAGetLastError(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492EC0
std::uintptr_t WSAIoctl(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x126528
std::uintptr_t WSAResetEvent(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492ED8
std::uintptr_t WSASetLastError(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492EC8
std::uintptr_t WSASocketW(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492EA0
std::uintptr_t WSAStartup(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x126548
std::uintptr_t WSAWaitForMultipleEvents(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492DB0
std::uintptr_t __WSAFDIsSet(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492DB8
std::uintptr_t accept(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492DC0
std::uintptr_t bind(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492DC8
std::uintptr_t closesocket(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492DD0
std::uintptr_t connect(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492E68
std::uintptr_t freeaddrinfo(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492E60
std::uintptr_t getaddrinfo(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492E98
std::uintptr_t gethostbyname(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492E50
std::uintptr_t gethostname(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492E70
std::uintptr_t getnameinfo(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492EB8
std::uintptr_t getpeername(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492ED0
std::uintptr_t getservbyname(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492DE0
std::uintptr_t getsockname(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492DE8
std::uintptr_t getsockopt(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492DF0
std::uintptr_t htonl(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492DF8
std::uintptr_t htons(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492EB0
std::uintptr_t inet_addr(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492E90
std::uintptr_t inet_ntoa(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492E80
std::uintptr_t inet_ntop(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492E78
std::uintptr_t inet_pton(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492DD8
std::uintptr_t ioctlsocket(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492E00
std::uintptr_t listen(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492E08
std::uintptr_t ntohl(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492E10
std::uintptr_t ntohs(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492E18
std::uintptr_t recv(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492E20
std::uintptr_t recvfrom(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492E28
std::uintptr_t select(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492E30
std::uintptr_t send(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492E38
std::uintptr_t sendto(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492E40
std::uintptr_t setsockopt(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492E88
std::uintptr_t shutdown(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=winsock iat_rva=0x3492E48
std::uintptr_t socket(std::uintptr_t = 0, ...) noexcept;
} // extern "C"

#endif // REA_PHASE1_STUB_WS2_32_HPP
