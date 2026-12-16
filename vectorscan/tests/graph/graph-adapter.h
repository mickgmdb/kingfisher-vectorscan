// Inserted inside the upstream graph's Boost property/descriptor wrappers.
// C++ property objects can contain std::string, so store them separately.
    struct vertex_node {
        ue2_graph *g;
        size_t serial;
        VertexPropertyType props;
    };
    struct edge_node {
        ue2_graph *g;
        size_t serial;
        EdgePropertyType props;
    };
public:
    RustGraph data;
    std::deque<vertex_node> vs;
    std::deque<edge_node> es;
    static constexpr size_t N_SPECIAL_VERTICES = 0;
    size_t next_vertex_index = 0, next_edge_index = 0;
public:
    using vertex_descriptor = graph_detail::vertex_descriptor<ue2_graph>;
    using edge_descriptor = graph_detail::edge_descriptor<ue2_graph>;
    friend vertex_descriptor;
    friend edge_descriptor;
    using vertices_size_type = size_t;
    using degree_size_type = size_t;
    using edges_size_type = size_t;
    template<class D, int Kind>
    struct iter : boost::iterator_facade<iter<D,Kind>,D,boost::bidirectional_traversal_tag,D> {
        std::shared_ptr<std::vector<D>> list;
        size_t i = 0;
        iter() = default;
        iter(std::shared_ptr<std::vector<D>> l, size_t j) : list(l), i(j) {}
        void increment() { ++i; }
        void decrement() { --i; }
        bool equal(const iter &o) const {return i == o.i;}
        D dereference() const {return list->at(i);}
    };
    using vertex_iterator = iter<vertex_descriptor,0>;
    using edge_iterator = iter<edge_descriptor,1>;
    using out_edge_iterator = iter<edge_descriptor,2>;
    using in_edge_iterator = iter<edge_descriptor,3>;
    using adjacency_iterator = iter<vertex_descriptor,4>;
    using inv_adjacency_iterator = iter<vertex_descriptor,5>;
    using VDesc = vertex_descriptor;
    using EDesc = edge_descriptor;
    static EDesc null_edge(){return EDesc();}
    static VDesc null_vertex(){return VDesc();}
    VDesc vertex_by_id(size_t i) const {return VDesc(const_cast<vertex_node *>(&vs.at(i)));}
    EDesc edge_by_id(size_t i) const {return EDesc(const_cast<edge_node *>(&es.at(i)));}
    size_t id(VDesc v) const {return v.raw()->serial;}
    size_t id(EDesc e) const {return e.raw()->serial;}
    void *handle() const {return data.handle();}
    VDesc add_vertex_impl() {
        auto i = rg_vertex(handle());
        vs.push_back({this,i,{}});
        vs.back().props.index = next_vertex_index++;
        return vertex_by_id(i);
    }
    std::pair<EDesc,bool> add_edge_impl(VDesc u,VDesc v) {
        auto i=rg_edge(handle(),id(u),id(v));
        es.push_back({this,i,{}});
        es.back().props.index=next_edge_index++;
        return {edge_by_id(i),true};
    }
    std::pair<EDesc,bool> edge_impl(VDesc u,VDesc v) const {
        auto i=rg_find(handle(),id(u),id(v));
        return {i==SIZE_MAX ? EDesc() : edge_by_id(i),i!=SIZE_MAX};
    }
    void remove_vertex_impl(VDesc v){rg_remove(handle(),0,id(v));}
    void remove_edge_impl(EDesc e){rg_remove(handle(),1,id(e));}
    void remove_edge_impl(VDesc u,VDesc v){
        while(auto e=edge_impl(u,v).first) remove_edge_impl(e);
    }
    void clear_out_edges_impl(VDesc v){rg_remove(handle(),2,id(v));}
    void clear_in_edges_impl(VDesc v){rg_remove(handle(),3,id(v));}
    static VDesc endpoint(EDesc e,unsigned side){
        auto g=e.raw()->g;
        return g->vertex_by_id(rg_get(g->handle(),side,g->id(e)));
    }
    static VDesc source_impl(EDesc e){return endpoint(e,4);}
    static VDesc target_impl(EDesc e){return endpoint(e,5);}
    static size_t out_degree_impl(VDesc v){return rg_get(v.raw()->g->handle(),2,v.raw()->serial);}
    static size_t in_degree_impl(VDesc v){return rg_get(v.raw()->g->handle(),3,v.raw()->serial);}
    static size_t degree_impl(VDesc v){return in_degree_impl(v)+out_degree_impl(v);}
    size_t num_vertices_impl() const {return rg_get(handle(),0,0);}
    size_t num_edges_impl() const {return rg_get(handle(),1,0);}
    template<class I> std::pair<I,I> range(unsigned kind,size_t v=0) const {
        using D=typename I::value_type;
        auto values=std::make_shared<std::vector<D>>();
        for(size_t i:data.ids(kind,v)){
            if constexpr(std::is_same<D,VDesc>::value) values->push_back(vertex_by_id(i));
            else values->push_back(edge_by_id(i));
        }
        return {I(values,0),I(values,values->size())};
    }
    auto vertices_impl() const {return range<vertex_iterator>(0);}
    auto edges_impl() const {return range<edge_iterator>(1);}
    static auto out_edges_impl(VDesc v){return v.raw()->g->template range<out_edge_iterator>(2,v.raw()->serial);}
    static auto in_edges_impl(VDesc v){return v.raw()->g->template range<in_edge_iterator>(3,v.raw()->serial);}
    static auto adjacent_vertices_impl(VDesc v){return v.raw()->g->template range<adjacency_iterator>(4,v.raw()->serial);}
    static auto inv_adjacent_vertices_impl(VDesc v){return v.raw()->g->template range<inv_adjacency_iterator>(5,v.raw()->serial);}
