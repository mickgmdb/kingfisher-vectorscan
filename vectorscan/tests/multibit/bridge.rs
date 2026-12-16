//! Test-only adapters for the unmodified Vectorscan multibit suites.
#[path="../../src/rust/multibit.rs"]
mod multibit;
use multibit::{Layout,Record};
use std::{ffi::c_void,slice::{from_raw_parts,from_raw_parts_mut}};
fn layout(n:u32)->Layout{Layout::new(n).unwrap()}
unsafe fn read<'a>(p:*const u8,n:u32)->&'a [u8]{from_raw_parts(p,layout(n).size())}
unsafe fn write<'a>(p:*mut u8,n:u32)->&'a mut [u8]{from_raw_parts_mut(p,layout(n).size())}

#[no_mangle] extern "C" fn rust_mmbit_size(n:u32)->u32{Layout::new(n).map_or(u32::MAX,|l|l.size() as u32)}
#[no_mangle] unsafe extern "C" fn mmbit_clear(p:*mut u8,n:u32){layout(n).clear(write(p,n))}
#[no_mangle] unsafe extern "C" fn mmbit_any(p:*const u8,n:u32)->bool{layout(n).any(read(p,n))}
#[no_mangle] unsafe extern "C" fn mmbit_any_precise(p:*const u8,n:u32)->bool{layout(n).first(read(p,n),0..n).is_some()}
#[no_mangle] unsafe extern "C" fn mmbit_all(p:*const u8,n:u32)->bool{layout(n).all(read(p,n))}
#[no_mangle] unsafe extern "C" fn mmbit_isset(p:*const u8,n:u32,i:u32)->bool{layout(n).contains(read(p,n),i)}
#[no_mangle] unsafe extern "C" fn mmbit_set(p:*mut u8,n:u32,i:u32)->bool{layout(n).set(write(p,n),i)}
#[no_mangle] unsafe extern "C" fn mmbit_unset(p:*mut u8,n:u32,i:u32){layout(n).unset(write(p,n),i)}
#[no_mangle] unsafe extern "C" fn mmbit_init_range(p:*mut u8,n:u32,a:u32,b:u32){layout(n).init_range(write(p,n),a..b)}
#[no_mangle] unsafe extern "C" fn mmbit_unset_range(p:*mut u8,n:u32,a:u32,b:u32){layout(n).unset_range(write(p,n),a..b)}
#[no_mangle] unsafe extern "C" fn mmbit_iterate(p:*const u8,n:u32,i:u32)->u32{layout(n).first(read(p,n),i.wrapping_add(1)..n).unwrap_or(u32::MAX)}
#[no_mangle] unsafe extern "C" fn mmbit_iterate_bounded(p:*const u8,n:u32,a:u32,b:u32)->u32{layout(n).first(read(p,n),a..b).unwrap_or(u32::MAX)}
#[no_mangle] extern "C" fn mmbit_sparse_iter_state_size(n:u32)->u32{layout(n).levels().max(2)}
#[no_mangle] unsafe extern "C" fn rust_plan(n:u32,a:u32,b:u32,ctx:*mut c_void,emit:extern "C" fn(*mut c_void,u32,u64,u32)){
    let l=layout(n);
    l.plan(a..b,|word,value|emit(ctx,(word*8) as u32,value,(l.size()-word*8).min(8) as u32))
}
#[no_mangle] unsafe extern "C" fn rust_sparse(n:u32,p:*const u32,len:usize,ctx:*mut c_void,emit:extern "C" fn(*mut c_void,*const Record,usize)){
    let records=layout(n).sparse(from_raw_parts(p,len));
    emit(ctx,records.as_ptr(),records.len())
}
#[no_mangle] unsafe extern "C" fn rust_first(p:*const u8,n:u32,start:u32,index:*mut u32,records:*const Record,len:usize)->u32{
    layout(n).sparse_first(read(p,n),from_raw_parts(records,len),start).map_or(u32::MAX,|(key,rank)|{*index=rank;key})
}
#[no_mangle] unsafe extern "C" fn rust_unset(p:*mut u8,n:u32,records:*const Record,len:usize){
    let data=write(p,n);
    let records=from_raw_parts(records,len);
    let mut start=0;
    while let Some((key,_))=layout(n).sparse_first(data,records,start){
        layout(n).unset(data,key);
        start=key+1;
    }
}
#[no_mangle] unsafe extern "C" fn mmbit_compsize(p:*const u8,n:u32)->usize{layout(n).packed_size(read(p,n)).unwrap_or(0)}
#[no_mangle] unsafe extern "C" fn mmbit_compress(p:*const u8,n:u32,out:*mut u8,used:*mut usize,len:usize)->i8{
    layout(n).compress(read(p,n),from_raw_parts_mut(out,len)).map_or(0,|written|{*used=written;1})
}
#[no_mangle] unsafe extern "C" fn mmbit_decompress(p:*mut u8,n:u32,input:*const u8,used:*mut usize,len:usize)->i8{
    layout(n).decompress(write(p,n),from_raw_parts(input,len)).map_or(0,|written|{*used=written;1})
}
