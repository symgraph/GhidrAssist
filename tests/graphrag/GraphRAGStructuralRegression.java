import ghidrassist.db.migration.SchemaMigrationRunner;
import ghidrassist.graphrag.BinaryKnowledgeGraph;
import ghidrassist.graphrag.nodes.KnowledgeNode;
import java.sql.*;
import java.util.*;
import java.util.concurrent.*;
import java.lang.reflect.*;

public class GraphRAGStructuralRegression {
    static final String B = "structural-test";
    static void check(boolean b, String m) { if (!b) throw new AssertionError(m); }
    static Connection fixture() throws Exception {
        Connection c = DriverManager.getConnection("jdbc:sqlite::memory:");
        try { new SchemaMigrationRunner(c).runMigrations(); return c; }
        catch (Exception e) { c.close(); throw e; }
    }
    static KnowledgeNode node(long a) { return KnowledgeNode.createFunction(B,a,"fn_"+a); }
    static void sql(Connection c,String q) throws Exception { try(Statement s=c.createStatement()){s.execute(q);} }
    static long count(Connection c,String q) throws Exception { try(Statement s=c.createStatement();ResultSet r=s.executeQuery(q)){check(r.next(),q);return r.getLong(1);} }
    static void pass(String m){System.out.println("PASS: "+m);}
    static BinaryKnowledgeGraph.GraphPersistenceException failure(Runnable r){
        try {r.run();} catch(BinaryKnowledgeGraph.GraphPersistenceException e){return e;}
        throw new AssertionError("Expected fatal persistence failure");
    }
    // Resolve actual EdgeType from the public API rather than guessing its package.
    static void edge(BinaryKnowledgeGraph g,String a,String b,String type){
        try {
            for(Method m: BinaryKnowledgeGraph.class.getMethods()){
                Class<?>[] p=m.getParameterTypes();
                if(m.getName().equals("queueEdgeForBatch") && p.length==3 && p[2].isEnum()){
                    Object t=Arrays.stream(p[2].getEnumConstants()).filter(x->((Enum<?>)x).name().equals(type)).findFirst().orElseThrow();
                    m.invoke(g,a,b,t);return;
                }
            }
            throw new AssertionError("Edge API not found");
        } catch(InvocationTargetException e){if(e.getCause() instanceof RuntimeException r)throw r;throw new AssertionError(e.getCause());}
        catch(ReflectiveOperationException e){throw new AssertionError(e);}
    }
    static void identity() throws Exception {
        try(Connection c=fixture()){
            BinaryKnowledgeGraph g=new BinaryKnowledgeGraph(c,B,null);
            String id=g.queueNodeForBatch(node(0)).getId();
            KnowledgeNode full=node(0);full.setRawContent("body");full.setSignature("sig");full.setDisassembly("asm");
            check(id.equals(g.queueNodeForBatch(full).getId()),"Pending zero-address identity");
            g.flushNodeBatch();
            check(id.equals(g.queueNodeForBatch(node(0)).getId()),"Persisted zero-address identity");g.flushNodeBatch();
            check(count(c,"SELECT count(*) FROM graph_nodes WHERE address=0 AND raw_content='body' AND signature='sig' AND disassembly='asm'")==1,"Merged structural content");pass("Pending and persisted zero-address identity; structural merge");
            String placeholder=g.queueNodeForBatch(node(100)).getId();g.flushNodeBatch();
            sql(c,"UPDATE graph_nodes SET llm_summary='keep', embedding=X'3F800000', is_stale=0 WHERE address=100");
            g=new BinaryKnowledgeGraph(c,B,null);
            full=node(100);full.setRawContent("recovered");
            full.addSecurityFlag("NETWORK");
            full.setNetworkAPIs(List.of("connect"));
            check(placeholder.equals(g.queueNodeForBatch(full).getId()),"Committed placeholder identity");g.flushNodeBatch();
            check(count(c,"SELECT count(*) FROM graph_nodes WHERE address=100 AND raw_content='recovered' AND llm_summary='keep' AND hex(embedding)='3F800000' AND is_stale=0")==1,"Semantic preservation");pass("Committed placeholder recovered without changing semantic data");
            KnowledgeNode recovered = g.getNodeByAddress(100);
            check(recovered.getSecurityFlags().contains("NETWORK") &&
                    recovered.getNetworkAPIs().contains("connect"), "Dropped placeholder features");
            recovered.addSecurityFlag("CALLS_VULNERABLE_FUNCTION");
            g.queueNodeForBatch(recovered);
            g.flushNodeBatch();
            check(g.getNodeByAddress(100).getSecurityFlags().containsAll(
                    List.of("NETWORK", "CALLS_VULNERABLE_FUNCTION")), "Lost caller flags");
            pass("Placeholder features and subsequent flags retained");
            g.queueNodeForBatch(node(101));g.flushNodeBatch();sql(c,"UPDATE graph_nodes SET user_edited=1 WHERE address=101");g=new BinaryKnowledgeGraph(c,B,null);
            full=node(101);full.setRawContent("must not persist");g.queueNodeForBatch(full);g.flushNodeBatch();
            check(count(c,"SELECT count(*) FROM graph_nodes WHERE address=101 AND user_edited=1 AND raw_content IS NULL")==1,"User-edited protection");pass("User-edited placeholder protected");
            String ext=g.queueNodeForBatch(KnowledgeNode.createExternalFunction(B,"same")).getId();
            String bin=g.queueNodeForBatch(KnowledgeNode.createBinary(B,"same")).getId();check(!ext.equals(bin),"Type collision");g.flushNodeBatch();
            check(ext.equals(g.queueNodeForBatch(KnowledgeNode.createExternalFunction(B,"same")).getId()),"External identity");
            check(bin.equals(g.queueNodeForBatch(KnowledgeNode.createBinary(B,"same")).getId()),"Binary identity");g.flushNodeBatch();
            check(count(c,"SELECT count(*) FROM graph_nodes WHERE name='same'")==2,"Addressless duplicate");pass("Addressless external and binary identities distinguished");
        }
    }
    static void concurrent() throws Exception {
        try(Connection c=fixture()){
            BinaryKnowledgeGraph g=new BinaryKnowledgeGraph(c,B,null);
            ExecutorService pool=Executors.newFixedThreadPool(8);CountDownLatch start=new CountDownLatch(1);
            List<Future<Map<Long,String>>> jobs=new ArrayList<>();
            try{
                for(int t=0;t<8;t++)jobs.add(pool.submit(()->{start.await();Map<Long,String> ids=new HashMap<>();for(long a=1000;a<1250;a++){KnowledgeNode n=node(a);n.setRawContent("body_"+a);ids.put(a,g.queueNodeForBatch(n).getId());}return ids;}));
                start.countDown();Map<Long,String> expected=jobs.get(0).get(60,TimeUnit.SECONDS);
                for(var job:jobs)check(expected.equals(job.get(60,TimeUnit.SECONDS)),"Concurrent canonical IDs differ");
            }finally{pool.shutdownNow();check(pool.awaitTermination(60,TimeUnit.SECONDS),"Workers did not terminate");}
            g.flushNodeBatch();check(count(c,"SELECT count(*) FROM graph_nodes")==250,"Concurrent node count");check(count(c,"SELECT count(*) FROM graph_nodes WHERE raw_content IS NOT NULL")==250,"Concurrent content count");pass("Eight workers, 2000 requests, 250 canonical nodes across batch threshold");
        }
    }
    static void edges() throws Exception {
        try(Connection c=fixture()){
            BinaryKnowledgeGraph g=new BinaryKnowledgeGraph(c,B,null);
            String a=g.queueNodeForBatch(node(1)).getId(),b=g.queueNodeForBatch(node(2)).getId();
            edge(g,a,b,"CALLS");edge(g,a,b,"CALLS");g.flushEdgeBatch();
            check(count(c,"SELECT count(*) FROM graph_nodes")==2,"Endpoints not committed");check(count(c,"SELECT count(*) FROM graph_edges")==1,"Duplicate edge");
            edge(g,a,b,"CALLS");edge(g,a,b,"REFERENCES");g.flushEdgeBatch();check(count(c,"SELECT count(*) FROM graph_edges")==2,"Typed edge persistence");pass("Endpoint flush and edge deduplication; distinct edge types in SQLite");
            edge(g,b,a,"CALLS");edge(g,a,"missing","CALLS");int pending=g.getPendingBatchCount();
            var e=failure(g::flushEdgeBatch);check(g.getPendingBatchCount()==pending,"Failed edges lost");check(count(c,"SELECT count(*) FROM graph_edges")==2,"Partial edge commit");check(c.getAutoCommit(),"Edge transaction state");check(failure(g::flushAllBatches)==e,"Original failure not retained");pass("Missing endpoint rolls back batch and latches original failure");
            g=new BinaryKnowledgeGraph(c,B,null);BinaryKnowledgeGraph other=new BinaryKnowledgeGraph(c,"foreign",null);String foreign=other.queueNodeForBatch(KnowledgeNode.createFunction("foreign",1,"foreign")).getId();other.flushNodeBatch();edge(g,a,foreign,"CALLS");failure(g::flushEdgeBatch);check(count(c,"SELECT count(*) FROM graph_edges")==2,"Foreign edge persisted");pass("Foreign endpoint rejected");
        }
    }
    static void rollback() throws Exception {
        try(Connection c=fixture()){
            BinaryKnowledgeGraph g=new BinaryKnowledgeGraph(c,B,null);g.queueNodeForBatch(node(1));g.queueNodeForBatch(node(2));
            sql(c,"CREATE TRIGGER reject_second BEFORE INSERT ON graph_nodes WHEN NEW.address=2 BEGIN SELECT RAISE(ABORT,'forced test failure'); END");
            var e=failure(g::flushNodeBatch);check(count(c,"SELECT count(*) FROM graph_nodes")==0,"Partial node commit");check(g.getPendingBatchCount()==2,"Failed node batch lost");check(c.getAutoCommit(),"Node auto-commit not restored");check(failure(()->g.queueNodeForBatch(node(3)))==e,"Latch not preserved");check(failure(g::flushAllBatches)==e,"Failed batch retried");pass("Forced second insert failure rolls back entire node batch; latch blocks retry");
        }
        try(Connection c=fixture()){
            BinaryKnowledgeGraph g=new BinaryKnowledgeGraph(c,B,null);g.queueNodeForBatch(node(1));c.setAutoCommit(false);
            failure(g::flushNodeBatch);check(!c.getAutoCommit(),"Foreign transaction changed");check(g.getPendingBatchCount()==1,"Pending node lost");c.rollback();c.setAutoCommit(true);pass("Active transaction rejected without changing ownership");
        }
    }
    static void cacheRefresh() throws Exception {
        try (Connection c = fixture()) {
            BinaryKnowledgeGraph g = new BinaryKnowledgeGraph(c, B, null);
            String id = g.queueNodeForBatch(node(10)).getId();
            g.flushNodeBatch();
            check(g.getNode(id).getRawContent() == null, "Expected placeholder");
            check(g.getNodesByType(ghidrassist.graphrag.nodes.NodeType.FUNCTION).size() == 1, "Initial list");
            KnowledgeNode full = node(10); full.setRawContent("recovered");
            g.queueNodeForBatch(full);
            String added = g.queueNodeForBatch(node(11)).getId();
            g.flushNodeBatch();
            check("recovered".equals(g.getNode(id).getRawContent()), "Stale individual cache");
            check(g.getNodesByType(ghidrassist.graphrag.nodes.NodeType.FUNCTION).size() == 2, "Stale type cache");
            check(g.getNodes(List.of(id, added)).size() == 2, "Bulk lookup missing node");
            pass("Sequential cache refresh after commit");
        }
        try (Connection c = fixture()) {
            BinaryKnowledgeGraph g = new BinaryKnowledgeGraph(c, B, null);
            String id = g.queueNodeForBatch(node(10)).getId(); g.flushNodeBatch();
            check(g.getNode(id).getRawContent() == null, "Expected cached placeholder");
            KnowledgeNode full = node(10); full.setRawContent("uncommitted");
            g.queueNodeForBatch(full); g.queueNodeForBatch(node(11));
            sql(c, "CREATE TRIGGER reject_new BEFORE INSERT ON graph_nodes WHEN NEW.address=11 BEGIN SELECT RAISE(ABORT,'forced rollback'); END");
            failure(g::flushNodeBatch);
            check(g.getNode(id).getRawContent() == null, "Failed update published to cache");
            check(count(c, "SELECT count(*) FROM graph_nodes WHERE address=10 AND raw_content IS NULL") == 1, "Failed update persisted");
            pass("Failed structural update not published to individual cache");
        }
    }
    static void uuidConflicts() throws Exception {
        for (boolean persisted : List.of(false, true)) {
            try (Connection c = fixture()) {
                BinaryKnowledgeGraph g = new BinaryKnowledgeGraph(c, B, null);
                String id = g.queueNodeForBatch(node(10)).getId();
                if (persisted) g.flushNodeBatch();
                KnowledgeNode conflicting = node(11); conflicting.setId(id);
                g.queueNodeForBatch(conflicting);
                var e = failure(g::flushNodeBatch);
                check(count(c, "SELECT count(*) FROM graph_nodes") == (persisted ? 1 : 0), "UUID collision changed database");
                check(g.getPendingBatchCount() == (persisted ? 1 : 2), "UUID collision lost pending nodes");
                check(c.getAutoCommit(), "UUID collision changed transaction state");
                check(failure(g::checkPersistenceFailure) == e, "UUID collision not latched");
                pass("Conflicting UUID rejected; persisted=" + persisted);
            }
        }
    }
    static void secondaryFailure() throws Exception {
        try (Connection c = fixture()) {
            java.util.concurrent.atomic.AtomicBoolean failRestore = new java.util.concurrent.atomic.AtomicBoolean(false);
            Connection wrapped = (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(), new Class<?>[]{Connection.class}, (proxy, method, args) -> {
                if (method.getName().equals("setAutoCommit") && Boolean.TRUE.equals(args[0]) && failRestore.get())
                    throw new SQLException("forced restore failure");
                try { return method.invoke(c, args); }
                catch (InvocationTargetException e) { throw e.getCause(); }
            });
            BinaryKnowledgeGraph g = new BinaryKnowledgeGraph(wrapped, B, null);
            String id = g.queueNodeForBatch(node(10)).getId(); g.flushNodeBatch();
            edge(g, id, "missing", "CALLS");
            failRestore.set(true);
            var e = failure(g::flushEdgeBatch);
            check(e.getCause().getCause().getMessage().contains("Missing or foreign edge endpoint"), "Original failure lost");
            check(Arrays.stream(e.getCause().getSuppressed()).anyMatch(x -> "forced restore failure".equals(x.getMessage())), "Restore failure not suppressed");
            check(count(c, "SELECT count(*) FROM graph_edges") == 0, "Failed edge persisted");
            check(failure(g::checkPersistenceFailure) == e, "Original latch lost");
            failRestore.set(false); c.setAutoCommit(true);
            pass("Original edge error retained when auto-commit restoration fails");
        }
    }
    public static void main(String[] args) throws Exception {check(args.length==0,"No database paths accepted");identity();concurrent();edges();rollback();cacheRefresh();uuidConflicts();secondaryFailure();System.out.println("STRUCTURAL REGRESSION TESTS PASSED");}
}
