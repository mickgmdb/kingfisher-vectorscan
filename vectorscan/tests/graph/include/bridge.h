#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>
#include <memory>
#include <deque>
#include <algorithm>
extern "C" {
void *rg_new();
void rg_free(void *);
size_t rg_vertex(void *);
size_t rg_edge(void *,size_t,size_t);
void rg_remove(void *,unsigned,size_t);
size_t rg_find(const void *,size_t,size_t);
size_t rg_get(const void *,unsigned,size_t);
size_t rg_ids(const void *,unsigned,size_t,size_t *);
}
struct RustGraph {
    std::unique_ptr<void,decltype(&rg_free)> data{rg_new(),rg_free};
    void *handle() const { return data.get(); }
    std::vector<size_t> ids(unsigned kind,size_t v=0) const {
        std::vector<size_t> result(rg_get(handle(),kind==0 || kind==7 ? 0 : 1,0));
        result.resize(rg_ids(handle(),kind,v,result.data()));
        return result;
    }
};
