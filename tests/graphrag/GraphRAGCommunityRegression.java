import ghidrassist.db.migration.SchemaMigrationRunner;
import ghidrassist.graphrag.BinaryKnowledgeGraph;
import ghidrassist.graphrag.community.Community;
import ghidrassist.graphrag.community.CommunityDetector;
import ghidrassist.graphrag.nodes.KnowledgeNode;
import ghidrassist.graphrag.nodes.EdgeType;
import java.sql.*;
import java.util.*;

public class GraphRAGCommunityRegression {
    static final String B = "community-test", F = "foreign-test";
    static void check(boolean b, String m) { if (!b) throw new AssertionError(m); }
    static void sql(Connection c, String q) throws Exception { try (Statement s=c.createStatement()) { s.execute(q); } }
    static List<String> rows(Connection c, String q) throws Exception {
        List<String> out=new ArrayList<>();
        try (Statement s=c.createStatement(); ResultSet r=s.executeQuery(q)) {
            while(r.next()) { List<String> row=new ArrayList<>(); for(int i=1;i<=r.getMetaData().getColumnCount();i++) row.add(r.getString(i)); out.add(row.toString()); }
        }
        return out;
    }
    static long count(Connection c,String q) throws Exception { try(Statement s=c.createStatement();ResultSet r=s.executeQuery(q)){check(r.next(),q);return r.getLong(1);} }
    static List<String> partition(Connection c) throws Exception {
        List<String> out=rows(c,"SELECT * FROM graph_communities ORDER BY id");
        out.addAll(rows(c,"SELECT * FROM community_members ORDER BY community_id,node_id")); return out;
    }
    static Map<Community,List<String>> group(String b,List<String> ids) {
        Community g=new Community(b,0);g.setName("test group");g.setMemberCount(ids.size());return Map.of(g,ids);
    }
    static BinaryKnowledgeGraph.GraphPersistenceException rejected(Runnable r) {
        try {r.run();} catch(BinaryKnowledgeGraph.GraphPersistenceException e){return e;} throw new AssertionError("Expected persistence failure");
    }
    static void test(boolean fk) throws Exception {
        try(Connection c=DriverManager.getConnection("jdbc:sqlite::memory:")) {
            new SchemaMigrationRunner(c).runMigrations();sql(c,"PRAGMA foreign_keys="+(fk?"ON":"OFF"));check(count(c,"PRAGMA foreign_keys")== (fk?1:0),"FK setting");
            BinaryKnowledgeGraph g=new BinaryKnowledgeGraph(c,B,null), other=new BinaryKnowledgeGraph(c,F,null);
            List<String> ids=new ArrayList<>();for(int i=0;i<12;i++) ids.add(g.queueNodeForBatch(KnowledgeNode.createFunction(B,100+i,"fn_"+i)).getId());
            String foreign=other.queueNodeForBatch(KnowledgeNode.createFunction(F,100,"foreign")).getId();other.flushNodeBatch();other.replaceDetectedCommunities(group(F,List.of(foreign)));
            String otherId=other.getNodeCommunity(foreign);check(otherId!=null,"Foreign community absent");
            for(int i=0;i<ids.size()-1;i++)g.queueEdgeForBatch(ids.get(i),ids.get(i+1),EdgeType.CALLS);g.flushAllBatches();
            List<String> nodes=rows(c,"SELECT * FROM graph_nodes ORDER BY id"),edges=rows(c,"SELECT * FROM graph_edges ORDER BY id");
            for(int round=0;round<3;round++){
                int n=new CommunityDetector(g,null).detectCommunities();check(n>0,"No communities");
                check(count(c,"SELECT count(*) FROM graph_communities WHERE binary_id='community-test'")==n,"Community count");
                check(count(c,"SELECT count(*) FROM community_members m JOIN graph_communities g ON g.id=m.community_id WHERE g.binary_id='community-test'")==ids.size(),"Membership count");
                check(count(c,"SELECT count(*) FROM (SELECT g.id FROM graph_communities g LEFT JOIN community_members m ON g.id=m.community_id GROUP BY g.id HAVING count(m.node_id)<>g.member_count)")==0,"Declared count mismatch");
                for(String id:ids){String cid=g.getNodeCommunity(id);check(cid!=null,"Missing membership");check(g.getCommunityMembers(cid).stream().anyMatch(x->id.equals(x.getId())),"Lookup mismatch");}
                check(rows(c,"PRAGMA foreign_key_check").isEmpty(),"FK violations");check(otherId.equals(other.getNodeCommunity(foreign)),"Foreign partition changed");
                check(nodes.equals(rows(c,"SELECT * FROM graph_nodes ORDER BY id")),"Nodes changed");check(edges.equals(rows(c,"SELECT * FROM graph_edges ORDER BY id")),"Edges changed");
            }
            System.out.println("PASS: Actual detector and repeated replacement, full membership coverage, unchanged graph and foreign partition; FK="+fk);
            check(g.getCommunity(otherId) == null && g.getCommunityMembers(otherId).isEmpty(),
                    "Foreign community visible by ID");
            Community higher = new Community(B, 1);
            higher.setName("higher level");
            higher.setMemberCount(1);
            g.upsertCommunity(higher);
            g.addCommunityMember(higher.getId(), ids.get(0), 1.0);
            new CommunityDetector(g, null).detectCommunities();
            check(g.getCommunityMembers(higher.getId()).size() == 1, "Higher level deleted");
            System.out.println("PASS: Binary-scoped lookups and higher-level preservation");
            List<String> before=partition(c);
            for(List<String> invalid:List.of(List.of("missing"),List.of(foreign),List.of(ids.get(0),ids.get(0)))){
                BinaryKnowledgeGraph fresh=new BinaryKnowledgeGraph(c,B,null);var e=rejected(()->fresh.replaceDetectedCommunities(group(B,invalid)));check(rejected(fresh::checkPersistenceFailure)==e,"Failure latch identity");check(c.getAutoCommit(),"Auto-commit not restored");check(before.equals(partition(c)),"Previous partition changed");
            }
            System.out.println("PASS: Missing, foreign and duplicate members rejected; previous partition preserved");
            sql(c,"CREATE TRIGGER reject_member BEFORE INSERT ON community_members WHEN NEW.node_id='"+ids.get(1)+"' BEGIN SELECT RAISE(ABORT,'forced community failure'); END");
            BinaryKnowledgeGraph failed=new BinaryKnowledgeGraph(c,B,null);rejected(()->failed.replaceDetectedCommunities(group(B,ids)));check(before.equals(partition(c)),"Partial replacement");check(c.getAutoCommit(),"Rollback state");sql(c,"DROP TRIGGER reject_member");
            System.out.println("PASS: Forced second membership insertion failure rolls back replacement");
            BinaryKnowledgeGraph active=new BinaryKnowledgeGraph(c,B,null);c.setAutoCommit(false);rejected(()->active.replaceDetectedCommunities(group(B,ids)));check(!c.getAutoCommit(),"Transaction ownership changed");check(before.equals(partition(c)),"Active transaction modified");c.rollback();c.setAutoCommit(true);
            System.out.println("PASS: Active transaction ownership preserved");
            if(!fk){String valid=g.getNodeCommunity(ids.get(0));sql(c,"INSERT INTO community_members(community_id,node_id,membership_score) VALUES ('000-orphan','"+ids.get(0)+"',1)");check(valid.equals(g.getNodeCommunity(ids.get(0))),"Orphan lookup");sql(c,"DELETE FROM community_members WHERE community_id='000-orphan'");System.out.println("PASS: Legacy orphan ignored by lookup");}
            check(rows(c,"PRAGMA foreign_key_check").isEmpty(),"Final FK violations");check(rows(c,"PRAGMA integrity_check").equals(List.of("[ok]")),"Integrity check");
        }
    }
    public static void main(String[] args) throws Exception {check(args.length==0,"No database paths accepted");test(true);test(false);System.out.println("COMMUNITY REGRESSION TESTS PASSED");}
}
