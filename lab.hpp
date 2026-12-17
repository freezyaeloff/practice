#pragma once
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <ctime>
#include <fstream>
#include <poll.h>
#include <stdexcept>
#include <string>

using Clock = std::chrono::steady_clock;
constexpr int PACKET_SIZE = 188 * 7;
constexpr uint32_t MAGIC = 0x5041434b;
constexpr long long MAX_PACKETS = 50000000;
inline std::atomic<bool> stopped{false};
static_assert(std::atomic<bool>::is_always_lock_free);
inline void stopHandler(int) { stopped.store(true, std::memory_order_relaxed); }
inline void setupSignals() {
    struct sigaction action{};
    action.sa_handler = stopHandler;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, nullptr) || sigaction(SIGTERM, &action, nullptr))
        throw std::runtime_error("Ошибка установки обработчика сигнала");
}
// Короткий poll не оставит процесс навсегда в ожидании, если сигнал уже пришёл.
inline void waitReadable(int fd) {
    pollfd item{fd, POLLIN, 0};
    while (!stopped) {
        int n = poll(&item, 1, 100);
        if (n > 0) return;
        if (n < 0 && errno != EINTR) throw std::runtime_error("Ошибка poll");
    }
    throw std::runtime_error("Остановлено до начала теста");
}
inline double cpuSeconds() {
    timespec t{};
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t)) throw std::runtime_error("Ошибка CPU clock");
    return t.tv_sec + t.tv_nsec * 1e-9;
}
inline std::ofstream openCsv(const std::string& path, const std::string& header) {
    std::ifstream old(path);
    std::string first;
    if (std::getline(old, first) && first != header)
        throw std::runtime_error("Несовместимый заголовок CSV, выбери новый файл: " + path);
    std::ofstream out(path, std::ios::app);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    if (out.tellp() == 0) out << header << '\n';
    return out;
}
