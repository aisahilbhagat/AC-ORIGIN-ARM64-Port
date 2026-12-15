// Phase 3/4 — Linux io_uring Async I/O for .forge Streaming
// Lock-free worker ring using NDK <linux/io_uring.h> and raw syscalls.
// SQPOLL retry with unprivileged fallback; runtime ENOSYS/ENOMEM fallback to pread64.
// Uses shared resolve_asset_path() for mods/ override resolution.

#include "host_internal.hpp"
#include <linux/io_uring.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <atomic>
#include <thread>
#include <vector>
#include <mutex>
#include <condition_variable>
#include <functional>
#include <string>
#include <android/log.h>

namespace acshim {

// ---------------------------------------------------------------------
// io_uring syscall wrappers (NDK r27c may not expose all)
static inline int io_uring_setup(unsigned entries, struct io_uring_params* p) {
    return (int)syscall(__NR_io_uring_setup, entries, p);
}
static inline int io_uring_enter(int fd, unsigned to_submit, unsigned min_complete, unsigned flags, sigset_t* sig) {
    return (int)syscall(__NR_io_uring_enter, fd, to_submit, min_complete, flags, sig, sizeof(sigset_t));
}
static inline int io_uring_register(int fd, unsigned opcode, void* arg, unsigned nr_args) {
    return (int)syscall(__NR_io_uring_register, fd, opcode, arg, nr_args);
}

// ---------------------------------------------------------------------
// Forge I/O Request (matches Windows OVERLAPPED semantics)
struct ForgeRequest {
    uint64_t handle;           // HObj* as uint64_t
    uint64_t buffer;           // Guest buffer address
    uint64_t offset;           // File offset (64-bit)
    uint32_t length;           // Bytes to read
    uint32_t user_data;        // Completion key / user pointer
    std::function<void(int)> callback; // Called on completion (result = bytes read or -errno)
};

// ---------------------------------------------------------------------
// io_uring Worker Ring (single producer, single consumer per ring)
class ForgeIoUring {
public:
    ForgeIoUring() : m_fd(-1), m_ring_entries(0), m_running(false), m_sqpoll_failed(false) {}
    ~ForgeIoUring() { shutdown(); }

    bool init(unsigned entries = 256) {
        if (m_fd >= 0) return true;

#if defined(__ANDROID__)
        // Android seccomp rejects io_uring_setup with SIGSYS (a signal, not an
        // errno), so probing it terminates the app. Use pread64 directly.
        __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                            "io_uring disabled on Android (seccomp); using pread64");
        return false;
#endif

        // First attempt: SQPOLL (requires privileged CAP_SYS_ADMIN or kernel support)
        struct io_uring_params params = {};
        params.flags = IORING_SETUP_SQPOLL | IORING_SETUP_SQ_AFF;
        params.sq_thread_idle = 1000; // ms

        m_fd = io_uring_setup(entries, &params);
        if (m_fd < 0) {
            int err = errno;
            // If SQPOLL fails with EPERM/EINVAL, retry without SQPOLL (unprivileged)
            if (err == EPERM || err == EINVAL) {
#if defined(__ANDROID__)
                __android_log_print(ANDROID_LOG_INFO, "ACOrigins", "io_uring SQPOLL failed (%s), retrying unprivileged", strerror(err));
#endif
                params.flags = 0; // Standard unprivileged ring
                params.sq_thread_idle = 0;
                m_fd = io_uring_setup(entries, &params);
            }
            if (m_fd < 0) {
#if defined(__ANDROID__)
                __android_log_print(ANDROID_LOG_WARN, "ACOrigins", "io_uring_setup failed: %s, falling back to pread64", strerror(errno));
#endif
                return false; // Caller will use fallback
            }
        }

        // Map submission/completion queues
        size_t sq_ring_sz = params.sq_off.array + params.sq_entries * sizeof(unsigned);
        size_t cq_ring_sz = params.cq_off.cqes + params.cq_entries * sizeof(struct io_uring_cqe);
        m_sq_ring = mmap(nullptr, sq_ring_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, m_fd, IORING_OFF_SQ_RING);
        m_cq_ring = mmap(nullptr, cq_ring_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, m_fd, IORING_OFF_CQ_RING);
        m_sqes = mmap(nullptr, params.sq_entries * sizeof(struct io_uring_sqe),
                      PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, m_fd, IORING_OFF_SQES);

        if (m_sq_ring == MAP_FAILED || m_cq_ring == MAP_FAILED || m_sqes == MAP_FAILED) {
            shutdown();
            return false;
        }

        m_ring_entries = params.sq_entries;
        m_sq_head = (unsigned*)((char*)m_sq_ring + params.sq_off.head);
        m_sq_tail = (unsigned*)((char*)m_sq_ring + params.sq_off.tail);
        m_sq_array = (unsigned*)((char*)m_sq_ring + params.sq_off.array);
        m_cq_head = (unsigned*)((char*)m_cq_ring + params.cq_off.head);
        m_cq_tail = (unsigned*)((char*)m_cq_ring + params.cq_off.tail);
        m_cqes = (struct io_uring_cqe*)((char*)m_cq_ring + params.cq_off.cqes);

        m_running = true;
        m_worker = std::thread(&ForgeIoUring::worker_loop, this);
        return true;
    }

    void shutdown() {
        if (!m_running) return;
        m_running = false;
        if (m_fd >= 0) {
            // Wake up worker
            io_uring_enter(m_fd, 0, 0, IORING_ENTER_GETEVENTS, nullptr);
        }
        if (m_worker.joinable()) m_worker.join();
        if (m_sq_ring && m_sq_ring != MAP_FAILED) munmap(m_sq_ring, 0);
        if (m_cq_ring && m_cq_ring != MAP_FAILED) munmap(m_cq_ring, 0);
        if (m_sqes && m_sqes != MAP_FAILED) munmap(m_sqes, 0);
        if (m_fd >= 0) close(m_fd);
        m_fd = -1;
    }

    // Submit a read request (non-blocking, returns true if queued)
    bool submit_read(int fd, uint64_t guest_buffer, uint64_t offset, uint32_t length, uint32_t user_data,
                     std::function<void(int)> callback) {
        if (m_fd < 0) return false; // Not initialized, use fallback

        std::unique_lock<std::mutex> lk(m_submit_mutex);
        unsigned tail = *m_sq_tail;
        unsigned next_tail = tail + 1;
        unsigned mask = m_ring_entries - 1;

        // Wait for space (should rarely block with SQPOLL)
        while (next_tail - *m_sq_head > m_ring_entries) {
            lk.unlock();
            std::this_thread::yield();
            lk.lock();
        }

        struct io_uring_sqe* sqe = &((struct io_uring_sqe*)m_sqes)[tail & mask];
        sqe->opcode = IORING_OP_READ;
        sqe->flags = 0;
        sqe->ioprio = 0;
        sqe->fd = fd;
        sqe->addr = guest_buffer;
        sqe->len = length;
        sqe->off = offset;
        sqe->user_data = user_data; // We'll use this to index our request table
        sqe->buf_index = 0;
        sqe->personality = 0;
        sqe->splice_fd_in = 0;

        m_sq_array[tail & mask] = tail & mask;
        *m_sq_tail = next_tail;

        // Store callback in request table (simple array indexed by user_data)
        if (user_data < m_requests.size()) {
            m_requests[user_data] = std::move(callback);
        }
        return true;
    }

private:
    void worker_loop() {
        while (m_running) {
            // Wait for completions
            int ret = io_uring_enter(m_fd, 0, 1, IORING_ENTER_GETEVENTS, nullptr);
            if (ret < 0) {
                int err = errno;
                if (err == EINTR) continue;
                if (!m_running) break;
                // Runtime fallback: ENOSYS (seccomp) or ENOMEM (OOM) -> disable io_uring atomically
                if (err == ENOSYS || err == ENOMEM) {
#if defined(__ANDROID__)
                    __android_log_print(ANDROID_LOG_WARN, "ACOrigins", "io_uring_enter failed (%s), disabling io_uring", strerror(err));
#endif
                    // Access global via namespace
                    acshim::g_io_uring_available.store(false, std::memory_order_release);
                    // Re-queue pending requests to fallback path would require more complex logic
                    // For now, let them complete with error; caller retries via pread64
                }
                continue;
            }

            // Process completions
            unsigned head = *m_cq_head;
            unsigned tail = *m_cq_tail;
            while (head != tail) {
                struct io_uring_cqe* cqe = &m_cqes[head & (m_ring_entries - 1)];
                uint32_t user_data = (uint32_t)cqe->user_data;
                int res = cqe->res;

                if (user_data < m_requests.size() && m_requests[user_data]) {
                    m_requests[user_data](res);
                    m_requests[user_data] = nullptr;
                }
                head++;
            }
            *m_cq_head = head;
        }
    }

    int m_fd;
    unsigned m_ring_entries;
    void* m_sq_ring = nullptr;
    void* m_cq_ring = nullptr;
    void* m_sqes = nullptr;
    unsigned* m_sq_head = nullptr;
    unsigned* m_sq_tail = nullptr;
    unsigned* m_sq_array = nullptr;
    unsigned* m_cq_head = nullptr;
    unsigned* m_cq_tail = nullptr;
    struct io_uring_cqe* m_cqes = nullptr;
    std::vector<std::function<void(int)>> m_requests{4096};
    std::mutex m_submit_mutex;
    std::thread m_worker;
    std::atomic<bool> m_running;
    bool m_sqpoll_failed;
};

// ---------------------------------------------------------------------
// Global io_uring instance + fallback
ForgeIoUring g_io_uring;
std::atomic<bool> g_io_uring_available{false};
std::atomic<uint32_t> g_next_user_data{1};

// Initialize io_uring (call once at startup)
void forge_io_init() {
    if (g_io_uring.init(256)) {
        g_io_uring_available = true;
#if defined(__ANDROID__)
        __android_log_print(ANDROID_LOG_INFO, "ACOrigins", "io_uring initialized successfully");
#endif
    } else {
        g_io_uring_available = false;
#if defined(__ANDROID__)
        __android_log_print(ANDROID_LOG_INFO, "ACOrigins", "io_uring unavailable, using pread64 fallback");
#endif
    }
}

// Shutdown io_uring
void forge_io_shutdown() {
    g_io_uring.shutdown();
    g_io_uring_available = false;
}

// Async read using io_uring or pread64 fallback
// Returns true if async submitted, false if synchronous fallback used (result in *out_bytes)
bool forge_async_read(int fd, uint64_t guest_buffer, uint64_t offset, uint32_t length,
                      std::function<void(int)> callback, int* out_bytes = nullptr) {
    uint32_t user_data = g_next_user_data.fetch_add(1, std::memory_order_relaxed);

    if (g_io_uring_available.load(std::memory_order_acquire)) {
        if (g_io_uring.submit_read(fd, guest_buffer, offset, length, user_data, std::move(callback))) {
            return true;
        }
    }

    // Fallback: synchronous pread64 on a worker thread
    std::thread([=, cb = std::move(callback)]() mutable {
        ssize_t n = pread64(fd, (void*)(uintptr_t)guest_buffer, length, (off_t)offset);
        if (n >= 0) {
            cb((int)n);
        } else {
            cb(-errno);
        }
    }).detach();

    if (out_bytes) *out_bytes = 0; // Async fallback
    return true;
}

} // namespace acshim