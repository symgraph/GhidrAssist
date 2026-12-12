import ghidrassist.db.migration.SchemaMigrationRunner;
import ghidrassist.graphrag.BinaryKnowledgeGraph;
import ghidrassist.graphrag.GraphRAGEngine;
import ghidrassist.graphrag.query.SimilarFunction;

import java.nio.ByteBuffer;
import java.sql.*;
import java.util.List;

/** Standalone regression tests using only a synthetic in-memory database. */
public class GraphRAGEmbeddingRegression {
    private static final String BINARY = "vector-test";

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static byte[] vector(float... values) {
        ByteBuffer buffer = ByteBuffer.allocate(values.length * Float.BYTES);
        for (float value : values) buffer.putFloat(value);
        return buffer.array();
    }

    private static void sql(Connection connection, String statement) throws SQLException {
        try (Statement s = connection.createStatement()) { s.execute(statement); }
    }

    private static long changes(Connection connection) throws SQLException {
        try (Statement s = connection.createStatement();
             ResultSet rs = s.executeQuery("SELECT total_changes()")) {
            check(rs.next(), "Missing total_changes result");
            return rs.getLong(1);
        }
    }

    private static void node(Connection c, String id, String binary, String type,
                             long address, byte[] embedding, boolean stale) throws SQLException {
        String statement = "INSERT INTO graph_nodes " +
                "(id,binary_id,type,address,name,llm_summary,embedding,is_stale) VALUES (?,?,?,?,?,?,?,?)";
        try (PreparedStatement s = c.prepareStatement(statement)) {
            s.setString(1, id);
            s.setString(2, binary);
            s.setString(3, type);
            s.setLong(4, address);
            s.setString(5, "fn_" + id);
            s.setString(6, "Synthetic summary " + id);
            s.setBytes(7, embedding);
            s.setInt(8, stale ? 1 : 0);
            check(s.executeUpdate() == 1, "Fixture node insertion: " + id);
        }
    }

    private static void function(Connection c, long address, byte[] embedding, boolean stale)
            throws SQLException {
        node(c, "n" + address, BINARY, "FUNCTION", address, embedding, stale);
    }

    private static void call(Connection c, String caller, String callee) throws SQLException {
        try (PreparedStatement s = c.prepareStatement(
                "INSERT INTO graph_edges (id,source_id,target_id,type) VALUES (?,?,?,'CALLS')")) {
            s.setString(1, caller + "-" + callee);
            s.setString(2, caller);
            s.setString(3, callee);
            check(s.executeUpdate() == 1, "Fixture edge insertion");
        }
    }

    private static void result(SimilarFunction actual, long address, double score) {
        check(actual.getAddress() == address, "Expected address " + address + ", got " + actual.getAddress());
        check(actual.getSimilarityType() == SimilarFunction.SimilarityType.EMBEDDING_SIMILARITY,
                "Expected embedding similarity");
        check(Math.abs(actual.getSimilarityScore() - score) < 0.000002,
                "Expected score " + score + ", got " + actual.getSimilarityScore());
    }

    public static void main(String[] args) throws Exception {
        check(args.length == 0, "No external database or other arguments are required");
        try (Connection c = DriverManager.getConnection("jdbc:sqlite::memory:")) {
            new SchemaMigrationRunner(c).runMigrations();
            // Insert ties out of address order to exercise deterministic ordering.
            function(c, 0, vector(1, 0), false);
            function(c, 2, vector(7, 0), false);
            function(c, 1, vector(1, 0), false);
            function(c, 3, vector(0, 1), false);
            function(c, 4, vector(-1, 0), false);
            function(c, 5, new byte[]{1, 2, 3}, false);
            function(c, 6, vector(Float.NaN, 1), false);
            function(c, 7, vector(Float.POSITIVE_INFINITY, 1), false);
            function(c, 8, vector(0, 0), false);
            function(c, 9, vector(1, 0, 0), false);
            function(c, 10, vector(1, 0), true);
            function(c, 11, null, false);
            function(c, 12, new byte[0], false);
            function(c, 13, vector(1, 2, 3, 4), false);
            function(c, 14, null, false);
            node(c, "foreign", "other-binary", "FUNCTION", 99, vector(1, 0), false);
            node(c, "external", BINARY, "EXTERNAL", 100, vector(1, 0), false);
            call(c, "n14", "n11");
            call(c, "n14", "n1");

            BinaryKnowledgeGraph graph = new BinaryKnowledgeGraph(c, BINARY, null);
            GraphRAGEngine engine = new GraphRAGEngine(graph);
            long before = changes(c);
            sql(c, "PRAGMA query_only=ON");
            List<SimilarFunction> hits = engine.getSimilarFunctions(0, 20);
            check(hits.size() == 4, "Candidate count: " + hits.size());
            result(hits.get(0), 1, 1);
            result(hits.get(1), 2, 1);
            result(hits.get(2), 3, 0);
            result(hits.get(3), 4, -1);
            check("fn_n1".equals(hits.get(0).getName()), "Name not preserved");
            check("Synthetic summary n1".equals(hits.get(0).getSummary()), "Summary not preserved");
            System.out.println("PASS: cosine, magnitudes, ties, metadata and candidate exclusions");

            result(engine.getSimilarFunctions(0, 1).get(0), 1, 1);
            check(engine.getSimilarFunctions(0, Integer.MAX_VALUE).size() == 4, "Large limit");
            hits = engine.getSimilarFunctions(0, 2);
            check(hits.size() == 2, "Positive limit");
            result(hits.get(0), 1, 1);
            result(hits.get(1), 2, 1);
            check(engine.getSimilarFunctions(0, 0).isEmpty(), "Zero limit");
            check(engine.getSimilarFunctions(0, -1).isEmpty(), "Negative limit");
            for (long address : new long[]{5, 6, 7, 8, 10, 11, 12, 99, 100, 999}) {
                check(graph.findEmbeddingSimilarFunctions(address, 5).isEmpty(), "Invalid source " + address);
            }
            check(graph.findEmbeddingSimilarFunctions(13, 5).orElseThrow().isEmpty(), "Valid source without matches");
            check(engine.getSimilarFunctions(13, 5).isEmpty(), "Empty vector results must not trigger fallback");
            System.out.println("PASS: source validation, limits and empty-result distinction");

            hits = engine.getSimilarFunctions(11, 1);
            check(hits.size() == 1 && hits.get(0).getAddress() == 1 &&
                    hits.get(0).getSimilarityType() == SimilarFunction.SimilarityType.SHARED_CALLERS,
                    "Missing embedding must use structural fallback");
            check(changes(c) == before, "Retrieval modified the database");
            System.out.println("PASS: structural fallback and read-only retrieval");

            sql(c, "PRAGMA query_only=OFF");
            sql(c, "ALTER TABLE graph_nodes RENAME COLUMN embedding TO disabled_embedding");
            try {
                engine.getSimilarFunctions(0, 5);
                throw new AssertionError("Database failure was swallowed");
            } catch (IllegalStateException expected) {
                check(expected.getCause() instanceof SQLException, "Missing SQL cause");
            }
            System.out.println("PASS: database failure propagated");
        }
        System.out.println("GRAPHRAG EMBEDDING REGRESSION TESTS PASSED");
    }
}
