#pragma once
#include "util/multibit.h"
#include "util/compile_error.h"
#include "rose/rose_build_scatter.h"
#include <vector>
#include <array>
struct record { u64a mask; u32 offset; };
struct mmbit_sparse_iter {std::vector<record> records;};
struct mmbit_sparse_state {u64a mask; u32 itkey;};
extern "C" {
void rust_plan(u32,u32,u32,void *,void(*)(void *,u32,u64a,u32));
void rust_sparse(u32,const u32 *,size_t,void *,void(*)(void *,const record *,size_t));
u32 rust_first(const u8 *,u32,u32,u32 *,const record *,size_t);
void rust_unset(u8 *,u32,const record *,size_t);
}

namespace ue2 {
inline u32 mmbit_size(u32 n){
    auto size=rust_mmbit_size(n);
    if(size==MMB_INVALID)throw ResourceLimitError();
    return size;
}
inline void mmbBuildInitRangePlan(u32 n,u32 from,u32 to,scatter_plan_raw *plan){
    rust_plan(n,from,to,plan,[](void *p,u32 offset,u64a value,u32 len){
        auto &out=*static_cast<scatter_plan_raw *>(p);
        if (len==8) out.p_u64a.push_back({offset,value});
        else for(u32 i=0;i<len;i++)out.p_u8.push_back({offset+i,static_cast<u8>(value>>(8*i))});
    });
}
inline std::array<mmbit_sparse_iter,1> mmbBuildSparseIterator(const std::vector<u32> &bits,u32 n){
    std::array<mmbit_sparse_iter,1> out;
    rust_sparse(n,bits.data(),bits.size(),&out[0],[](void *p,const record *records,size_t count){
        static_cast<mmbit_sparse_iter *>(p)->records.assign(records,records+count);
    });
    return out;
}
}
inline u32 mmbit_sparse_iter_begin(const u8 *data,u32 n,u32 *index,const mmbit_sparse_iter *it,mmbit_sparse_state *){
    return rust_first(data,n,0,index,it->records.data(),it->records.size());
}
inline u32 mmbit_sparse_iter_next(const u8 *data,u32 n,u32 last,u32 *index,const mmbit_sparse_iter *it,mmbit_sparse_state *){
    return rust_first(data,n,last+1,index,it->records.data(),it->records.size());
}
inline void mmbit_sparse_iter_unset(u8 *data,u32 n,const mmbit_sparse_iter *it,mmbit_sparse_state *){
    rust_unset(data,n,it->records.data(),it->records.size());
}
