// ring_buffer.hpp - the circular queue promised in your DSA report, now real.
//
// A fixed array of slots plus two indexes:
//   rear_  = where the next packet is written
//   front_ = where the next packet is read
// Both indexes wrap around with "% capacity", so memory is fixed and nothing is
// ever shifted. Two threads use it: the capture thread pushes, the analysis
// thread pops, so a mutex protects the indexes.
//
// When the buffer is full:
//   live capture : the new packet is DROPPED and counted (we must never stall the NIC)
//   pcap replay  : push() waits for space, so a replay never loses packets
#pragma once
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <mutex>
#include <utility>
#include <vector>

enum class PopResult { Got, Timeout, Closed };

template <typename T>
class RingBuffer {
public:
    explicit RingBuffer(std::size_t capacity) : slots_(capacity), capacity_(capacity) {}

    // Returns true if the item was stored.
    bool push(T item, bool blockWhenFull) {
        std::unique_lock<std::mutex> lock(m_);
        if (count_ == capacity_) {
            if (!blockWhenFull) {
                ++dropped_;
                return false;
            }
            notFull_.wait(lock, [&] { return count_ < capacity_ || closed_; });
            if (closed_) return false;
        }
        slots_[rear_] = std::move(item);
        rear_ = (rear_ + 1) % capacity_;  // wrap around
        ++count_;
        notEmpty_.notify_one();
        return true;
    }

    // Waits up to timeoutMs for an item.
    PopResult pop(T& out, int timeoutMs) {
        std::unique_lock<std::mutex> lock(m_);
        notEmpty_.wait_for(lock, std::chrono::milliseconds(timeoutMs),
                           [&] { return count_ > 0 || closed_; });
        if (count_ == 0) return closed_ ? PopResult::Closed : PopResult::Timeout;
        out = std::move(slots_[front_]);
        front_ = (front_ + 1) % capacity_;  // wrap around
        --count_;
        notFull_.notify_one();
        return PopResult::Got;
    }

    // Tell the consumer that no more packets will arrive.
    void close() {
        std::lock_guard<std::mutex> lock(m_);
        closed_ = true;
        notEmpty_.notify_all();
        notFull_.notify_all();
    }

    std::size_t size() const { std::lock_guard<std::mutex> l(m_); return count_; }
    std::size_t capacity() const { return capacity_; }
    std::size_t dropped() const { std::lock_guard<std::mutex> l(m_); return dropped_; }

private:
    std::vector<T> slots_;
    std::size_t capacity_;
    std::size_t front_ = 0, rear_ = 0, count_ = 0, dropped_ = 0;
    bool closed_ = false;
    mutable std::mutex m_;
    std::condition_variable notEmpty_, notFull_;
};
