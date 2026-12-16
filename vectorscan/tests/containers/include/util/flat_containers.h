#pragma once

// Test-only typed facade. Rust owns the collection and its elements. C++
// constructs the fixture objects, supplies type-specific operations and
// translates STL iterator syntax to a slot in the Rust collection.
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iterator>
#include <limits>
#include <memory>
#include <stdexcept>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

namespace ue2 {
namespace bridge {
struct object {
    void *data;
    int (*compare)(const void *, const void *);
    size_t (*hash)(const void *);
    void (*destroy)(void *);
};

extern "C" {
void *vs_collection_new(bool, bool);
void vs_collection_free(void *);
size_t vs_collection_len(const void *);
void vs_collection_clear(void *);
void *vs_collection_row(const void *, size_t);
size_t vs_collection_insert(void *, object, object, bool *);
size_t vs_collection_find(const void *, object);
void vs_collection_erase(void *, size_t, size_t);
int vs_collection_compare(const void *, const void *);
uint64_t vs_collection_hash(const void *);
void *vs_allocate(size_t, size_t);
void vs_deallocate(void *, size_t, size_t);
}

template<class T> struct allocator {
    T *allocate(size_t n) {
        if (n > std::numeric_limits<std::ptrdiff_t>::max() / sizeof(T)) {
            throw std::bad_alloc();
        }
        void *p = vs_allocate(sizeof(T) * n, alignof(T));
        if (!p) { throw std::bad_alloc(); }
        return static_cast<T *>(p);
    }
    void deallocate(T *p, size_t n) {
        vs_deallocate(p, sizeof(T) * n, alignof(T));
    }
};

template<class T> class cursor {
public:
    using difference_type = std::ptrdiff_t;
    using iterator_category = std::random_access_iterator_tag;
    using value_type = std::remove_const_t<T>;
    using pointer = T *;
    using reference = T &;
    const void *store;
    difference_type index;

    cursor(const void *s = nullptr, difference_type i = 0) : store(s), index(i) {}
    template<class U, class = std::enable_if_t<std::is_convertible_v<U *, T *>>>
    cursor(const cursor<U> &other) : store(other.store), index(other.index) {}
    pointer operator->() const { return static_cast<T *>(vs_collection_row(store, index)); }
    reference operator*() const { return *operator->(); }
    reference operator[](difference_type n) const { return *(*this + n); }
    cursor &operator++() { ++index; return *this; }
    cursor operator++(int) { auto prev = *this; ++*this; return prev; }
    cursor &operator--() { --index; return *this; }
    cursor operator--(int) { auto prev = *this; --*this; return prev; }
    cursor &operator+=(difference_type n) { index += n; return *this; }
    cursor &operator-=(difference_type n) { index -= n; return *this; }
    cursor operator+(difference_type n) const { return {store, index + n}; }
    cursor operator-(difference_type n) const { return {store, index - n}; }
    template<class U> difference_type operator-(cursor<U> b) const { return index - b.index; }
    template<class U> bool operator==(cursor<U> b) const { return store == b.store && index == b.index; }
    template<class U> bool operator!=(cursor<U> b) const { return !(*this == b); }
    template<class U> bool operator<(cursor<U> b) const { return index < b.index; }
};

template<class T, class Compare>
int compare(const void *a, const void *b) {
    const auto &x = *static_cast<const T *>(a);
    const auto &y = *static_cast<const T *>(b);
    return Compare()(x, y) ? -1 : Compare()(y, x) ? 1 : 0;
}

template<class T> size_t hash_key(const void *p) {
    // Only ordered indices and explicit std::hash calls require hashing.
    if constexpr (std::is_invocable_v<std::hash<T>, const T &>) {
        return std::hash<T>()(*static_cast<const T *>(p));
    } else {
        throw std::logic_error("Unhashable fixture object");
    }
}

template<class K, class V, class C, bool Ordered> class collection {
    static constexpr bool is_set = std::is_void_v<V>;
    using value = std::conditional_t<is_set, K, std::pair<K, V>>;
    using mapped = std::conditional_t<is_set, K, V>;
    void *store;
    static const K &key(const value &v) {
        if constexpr (is_set) { return v; }
        else { return v.first; }
    }
    static object view(const K &k) {
        return {const_cast<K *>(&k), compare<K, C>, hash_key<K>, nullptr};
    }
    static object own(value *p) {
        if constexpr (is_set) {
            return {p, compare<K, C>, hash_key<K>, [](void *v) { delete static_cast<K *>(v); }};
        } else {
            return {p, compare<value, std::less<value>>,
                    [](const void *v) { return hash_key<V>(&static_cast<const value *>(v)->second); },
                    [](void *v) { delete static_cast<value *>(v); }};
        }
    }
public:
    using value_type = value;
    using iterator = cursor<std::conditional_t<Ordered && !is_set, value, const value>>;
    using const_iterator = cursor<const value>;
    using reverse_iterator = std::reverse_iterator<iterator>;
    using const_reverse_iterator = std::reverse_iterator<const_iterator>;

    collection() : store(vs_collection_new(Ordered, !is_set)) {}
    ~collection() { vs_collection_free(store); }
    template<class Iter> collection(Iter first, Iter last) : collection() { insert(first, last); }
    collection(std::initializer_list<value> init) : collection(init.begin(), init.end()) {}
    collection(const collection &other) : collection(other.begin(), other.end()) {}
    collection(collection &&other) noexcept : collection() { std::swap(store, other.store); }
    collection &operator=(collection other) { std::swap(store, other.store); return *this; }
    friend void swap(collection &a, collection &b) noexcept { std::swap(a.store, b.store); }

    iterator begin() { return {store, 0}; }
    iterator end() { return {store, static_cast<std::ptrdiff_t>(size())}; }
    const_iterator begin() const { return {store, 0}; }
    const_iterator end() const { return {store, static_cast<std::ptrdiff_t>(size())}; }
    const_iterator cbegin() const { return begin(); }
    const_iterator cend() const { return end(); }
    reverse_iterator rbegin() { return reverse_iterator(end()); }
    reverse_iterator rend() { return reverse_iterator(begin()); }
    const_reverse_iterator rbegin() const { return const_reverse_iterator(end()); }
    const_reverse_iterator rend() const { return const_reverse_iterator(begin()); }
    const_reverse_iterator crbegin() const { return rbegin(); }
    const_reverse_iterator crend() const { return rend(); }

    allocator<value> get_allocator() const { return {}; }
    size_t size() const { return vs_collection_len(store); }
    size_t max_size() const { return std::numeric_limits<std::ptrdiff_t>::max() / sizeof(value); }
    bool empty() const { return size() == 0; }
    void clear() { vs_collection_clear(store); }
    C key_comp() const { return {}; }
    auto value_comp() const {
        return [](const value &a, const value &b) { return C()(key(a), key(b)); };
    }

    template<class... Args>
    std::pair<iterator, bool> emplace(Args &&...args) {
        auto *row = new value(std::forward<Args>(args)...);
        bool added;
        auto i = vs_collection_insert(store, view(key(*row)), own(row), &added);
        return {begin() + i, added};
    }
    auto insert(value v) { return emplace(std::move(v)); }
    template<class Iter> void insert(Iter first, Iter last) {
        for (; first != last; ++first) { emplace(*first); }
    }
    void insert(std::initializer_list<value> init) { insert(init.begin(), init.end()); }
    iterator find(const K &k) { return begin() + vs_collection_find(store, view(k)); }
    const_iterator find(const K &k) const { return begin() + vs_collection_find(store, view(k)); }
    size_t count(const K &k) const { return find(k) != end(); }
    void erase(iterator first, iterator last) { vs_collection_erase(store, first.index, last.index); }
    void erase(iterator pos) { erase(pos, pos + 1); }
    size_t erase(const K &k) {
        auto pos = find(k);
        if (pos == end()) { return 0; }
        erase(pos);
        return 1;
    }
    mapped &at(const K &k) {
        auto it = find(k);
        if (it == end()) { throw std::out_of_range("key"); }
        return const_cast<mapped &>(it->second);
    }
    mapped &operator[](const K &k) {
        auto it = find(k);
        if (it == end()) { it = emplace(k, mapped{}).first; }
        return const_cast<mapped &>(it->second);
    }
    size_t hash() const { return vs_collection_hash(store); }
    bool operator==(const collection &other) const { return vs_collection_compare(store, other.store) == 0; }
    bool operator!=(const collection &other) const { return !(*this == other); }
    bool operator<(const collection &other) const { return vs_collection_compare(store, other.store) < 0; }
    bool operator>(const collection &other) const { return other < *this; }
    bool operator<=(const collection &other) const { return !(other < *this); }
    bool operator>=(const collection &other) const { return !(*this < other); }
};
} // namespace bridge

template<class K, class C = std::less<K>>
using flat_set = bridge::collection<K, void, C, false>;
template<class K, class V, class C = std::less<K>>
using flat_map = bridge::collection<K, V, C, false>;
template<class K>
using insertion_ordered_set = bridge::collection<K, void, std::less<K>, true>;
template<class K, class V>
using insertion_ordered_map = bridge::collection<K, V, std::less<K>, true>;
} // namespace ue2

namespace std {
template<class K, class V, class C, bool O>
struct hash<ue2::bridge::collection<K, V, C, O>> {
    size_t operator()(const ue2::bridge::collection<K, V, C, O> &c) const { return c.hash(); }
};
} // namespace std
