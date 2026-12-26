// linked_list.hpp - singly linked list with a tail pointer (append in O(1)).
// Each network flow keeps one of these to remember the first packets of its
// conversation in arrival order, as described in your DSA report.
#pragma once
#include <cstddef>

template <typename T>
class LinkedList {
public:
    struct Node {
        T value;
        Node* next = nullptr;
        explicit Node(const T& v) : value(v) {}
    };

    LinkedList() = default;
    LinkedList(const LinkedList&) = delete;             // copying a raw-pointer list would double-delete
    LinkedList& operator=(const LinkedList&) = delete;
    ~LinkedList() { clear(); }

    void push_back(const T& value) {
        Node* node = new Node(value);
        if (tail_ == nullptr) head_ = tail_ = node;  // empty list
        else { tail_->next = node; tail_ = node; }
        ++size_;
    }

    void clear() {
        while (head_ != nullptr) {
            Node* next = head_->next;
            delete head_;
            head_ = next;
        }
        tail_ = nullptr;
        size_ = 0;
    }

    std::size_t size() const { return size_; }
    const Node* head() const { return head_; }

private:
    Node* head_ = nullptr;
    Node* tail_ = nullptr;
    std::size_t size_ = 0;
};
