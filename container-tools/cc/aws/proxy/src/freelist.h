/*
 * Copyright 2022 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef FREELIST_H_
#define FREELIST_H_

#include <cstddef>
#include <mutex>
#include <new>
#include <type_traits>

namespace google::scp::proxy {
// A simple synchronized unbounded freelist. Requires T to contain a "next"
// pointer.
template <typename T>
class Freelist {
 public:
  using BlockType = std::remove_pointer_t<T>;

  Freelist() : head_(nullptr), size_(0) {}

  ~Freelist() { Clear(); }

  // Get a new object from the freelist. If none available, BlockType::Alloc()
  // is called to allocate new block.
  BlockType* New() {
    BlockType* ret = nullptr;
    {
      std::lock_guard<std::mutex> lock(mu_);
      if (head_ != nullptr) {
        ret = head_;
        head_ = head_->next;
        --size_;
      }
    }
    if (ret == nullptr) {
      return BlockType::Alloc();
    }
    // Do initialization before returning.
    return new (ret) BlockType();
  }

  // Dispose a block. The block is given back to the freelist.
  void Delete(BlockType* block) {
    if (block == nullptr) {
      return;
    }
    std::lock_guard<std::mutex> lock(mu_);
    block->next = head_;
    head_ = block;
    ++size_;
  }

  // Dispose a whole block chain. The blocks are given back to the freelist.
  void DeleteChain(BlockType* head) {
    if (head == nullptr) {
      return;
    }
    size_t count = 1;
    BlockType* tail = head;
    for (; tail->next != nullptr; tail = tail->next) {
      ++count;
    }
    std::lock_guard<std::mutex> lock(mu_);
    tail->next = head_;
    head_ = head;
    size_ += count;
  }

  // Clear all the blocks saved.
  void Clear() {
    BlockType* head = nullptr;
    {
      std::lock_guard<std::mutex> lock(mu_);
      head = head_;
      head_ = nullptr;
      size_ = 0;
    }
    while (head != nullptr) {
      BlockType* next = head->next;
      BlockType::Dealloc(head);
      head = next;
    }
  }

  // Fill the freelist with N blocks.
  void FillN(size_t n) {
    while (n--) {
      BlockType* block = BlockType::Alloc();
      Delete(block);
    }
  }

  size_t Size() const {
    std::lock_guard<std::mutex> lock(mu_);
    return size_;
  }

 private:
  mutable std::mutex mu_;
  BlockType* head_;
  size_t size_;
};  // Freelist
}  // namespace google::scp::proxy

#endif  // FREELIST_H_
