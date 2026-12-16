#pragma once
#include "util/supervector/supervector.hpp"
#include "nfa/limex_shuffle.h"
template<size_t N>
u32 packedExtract(SuperVector<N> x,SuperVector<N> p,SuperVector<N> c){
    return packed_extract(N,&x,&p,&c);
}
