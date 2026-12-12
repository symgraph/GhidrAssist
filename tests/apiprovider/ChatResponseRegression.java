import com.sun.net.httpserver.HttpServer;
import ghidrassist.apiprovider.*;
import ghidrassist.apiprovider.exceptions.*;
import ghidrassist.apiprovider.exceptions.ResponseException.ResponseErrorType;
import ghidrassist.db.migration.SchemaMigrationRunner;
import ghidrassist.graphrag.BinaryKnowledgeGraph;
import ghidrassist.graphrag.extraction.SemanticExtractor;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.sql.*;
import java.util.*;
import java.util.concurrent.atomic.*;

public class ChatResponseRegression {
    static final String VALID = "{\"choices\":[{\"finish_reason\":\"stop\",\"message\":{\"content\":\"  valid text  \"}}]}";
    static final String NULL = "{\"choices\":[{\"finish_reason\":\"stop\",\"message\":{\"content\":null}}]}";
    static final String EMPTY = "{\"choices\":[{\"message\":{\"content\":\"\"}}]}";
    static final String BLANK = "{\"choices\":[{\"message\":{\"content\":\"   \\t\"}}]}";
    static final String THINK = "{\"choices\":[{\"message\":{\"content\":\"<think>internal</think>\"}}]}";
    static final List<ChatMessage> MESSAGES = List.of(new ChatMessage("user", "offline test"));
    static void check(boolean condition, String message) { if (!condition) throw new AssertionError(message); }
    static class Provider extends OpenAIPlatformApiProvider {
        final AtomicInteger embeddingCalls = new AtomicInteger();
        Provider(String url) {
            super("offline-test", "offline-model", 128, url, "dummy-key", false, true, 5);
            // Bound transport failures in this test only; response retry code is unchanged.
            retryHandler = new RetryHandler(1, this);
        }
        @Override public double[] getEmbeddings(String text) {
            embeddingCalls.incrementAndGet();
            return new double[]{1.0, 2.0};
        }
        void close() { client.connectionPool().evictAll(); client.dispatcher().executorService().shutdownNow(); }
    }
    static class Fixture implements AutoCloseable {
        final HttpServer server;
        final AtomicInteger calls = new AtomicInteger();
        final AtomicReference<Throwable> serverError = new AtomicReference<>();
        final Provider provider;
        Fixture(String... responses) throws Exception {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/", exchange -> {
                try {
                    check("/chat/completions".equals(exchange.getRequestURI().getPath()), "Unexpected endpoint");
                    check("POST".equals(exchange.getRequestMethod()), "Unexpected method");
                    exchange.getRequestBody().readAllBytes();
                    int i = calls.getAndIncrement();
                    byte[] body = responses[Math.min(i,responses.length-1)].getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().set("Content-Type", "application/json");
                    exchange.sendResponseHeaders(200, body.length);
                    exchange.getResponseBody().write(body);
                } catch (Throwable e) { serverError.compareAndSet(null,e); }
                finally { exchange.close(); }
            });
            server.start();
            provider = new Provider("http://127.0.0.1:" + server.getAddress().getPort() + "/");
        }
        void verify(int expected) {
            check(serverError.get()==null, "Mock server failure: " + serverError.get());
            check(calls.get()==expected, "Expected " + expected + " requests, got " + calls.get());
        }
        public void close() { provider.close(); server.stop(0); }
    }
    static void success(String label, int attempts, String... responses) throws Exception {
        try (Fixture f = new Fixture(responses)) {
            check("  valid text  ".equals(f.provider.createChatCompletion(MESSAGES)), label + ": text changed");
            f.verify(attempts);
        }
        System.out.println("PASS: " + label);
    }
    static void failure(String label, ResponseErrorType type, int attempts, String... responses) throws Exception {
        try (Fixture f = new Fixture(responses)) {
            try { f.provider.createChatCompletion(MESSAGES); throw new AssertionError(label + ": accepted invalid response"); }
            catch (ResponseException e) {
                check(e.getResponseErrorType()==type, label + ": unexpected type " + e.getResponseErrorType());
                check(e.getCategory()==APIProviderException.ErrorCategory.RESPONSE_ERROR, "Wrong category");
                check("offline-test".equals(e.getProviderName()) && "createChatCompletion".equals(e.getOperation()), "Wrong exception context");
                check(e.getCause()==null, "Unexpected parser cause");
            }
            f.verify(attempts);
        }
        System.out.println("PASS: " + label);
    }
    static void interrupted() throws Exception {
        try (Fixture f = new Fixture(NULL)) {
            AtomicReference<Throwable> error = new AtomicReference<>();
            AtomicBoolean flag = new AtomicBoolean();
            Thread worker = new Thread(() -> {
                try { f.provider.createChatCompletion(MESSAGES); error.set(new AssertionError("Unexpected success")); }
                catch (Throwable e) { error.set(e); flag.set(Thread.currentThread().isInterrupted()); }
            }, "offline-response-interrupt");
            worker.setDaemon(true); worker.start();
            long deadline = System.nanoTime()+5_000_000_000L;
            boolean sleeping=false;
            while(worker.isAlive() && System.nanoTime()<deadline) {
                if (worker.getState()==Thread.State.TIMED_WAITING && Arrays.stream(worker.getStackTrace()).anyMatch(s -> s.getClassName().equals("java.lang.Thread") && s.getMethodName().startsWith("sleep"))) { sleeping=true; break; }
                Thread.sleep(5);
            }
            worker.interrupt(); worker.join(5000);
            check(sleeping && !worker.isAlive(), "Retry sleep not observed or worker not stopped");
            check(error.get() instanceof APIProviderException e && e.getCategory()==APIProviderException.ErrorCategory.CANCELLED, "Expected cancellation: " + error.get());
            check(flag.get(), "Interrupt flag lost"); f.verify(1);
        }
        System.out.println("PASS: Interrupted response retry");
    }
    static void semantic(String label, boolean success, int attempts, String... responses) throws Exception {
        byte[] vector={63,-128,0,0,64,0,0,0};
        try (Fixture f = new Fixture(responses); Connection c=DriverManager.getConnection("jdbc:sqlite::memory:")) {
            new SchemaMigrationRunner(c).runMigrations();
            try (PreparedStatement p=c.prepareStatement("INSERT INTO graph_nodes (id,binary_id,type,address,name,raw_content,created_at,updated_at,is_stale,user_edited,embedding) VALUES (?,?,?,?,?,?,?,?,?,?,?)")) {
                p.setString(1,"test-function"); p.setString(2,"offline-test"); p.setString(3,"FUNCTION"); p.setLong(4,4096); p.setString(5,"test_function"); p.setString(6,"Original function body"); p.setLong(7,123); p.setLong(8,123); p.setInt(9,1); p.setInt(10,0); p.setBytes(11,vector); check(p.executeUpdate()==1,"Seed failure");
            }
            BinaryKnowledgeGraph graph=new BinaryKnowledgeGraph(c,"offline-test",null);
            SemanticExtractor.ExtractionResult r=new SemanticExtractor(f.provider,graph).summarizeStaleNodes(1,null);
            check(r.summarized==(success?1:0) && r.embeddingsGenerated==(success?1:0) && r.errors==(success?0:1), label+": counters: "+r);
            check(f.provider.embeddingCalls.get()==(success?1:0), "Unexpected embedding call count");
            f.verify(attempts);
            try(Statement s=c.createStatement(); ResultSet row=s.executeQuery("SELECT raw_content,llm_summary,embedding,is_stale,user_edited,updated_at FROM graph_nodes WHERE id='test-function'")) {
                check(row.next(),"Missing fixture node"); check("Original function body".equals(row.getString(1)),"Body changed");
                check(success ? "valid text".equals(row.getString(2)) : row.getString(2)==null,"Summary mismatch");
                check(row.getInt(4)==(success?0:1) && row.getInt(5)==0,"Flags changed incorrectly");
                if(!success) { check(Arrays.equals(vector,row.getBytes(3)),"Embedding changed"); check(row.getLong(6)==123,"Timestamp changed"); }
                else check(row.getBytes(3)!=null && row.getBytes(3).length==8,"Missing mock embedding");
            }
        }
        System.out.println("PASS: semantic " + label);
    }
    public static void main(String[] args) throws Exception {
        success("Valid text unchanged",1,VALID);
        success("Null then valid",2,NULL,VALID);
        success("Third attempt succeeds",3,NULL,EMPTY,VALID);
        failure("Persistent null",ResponseErrorType.EMPTY_RESPONSE,3,NULL);
        failure("Persistent blank",ResponseErrorType.EMPTY_RESPONSE,3,BLANK);
        failure("Missing content",ResponseErrorType.MISSING_REQUIRED_FIELD,1,"{\"choices\":[{\"message\":{}}]}");
        failure("Malformed JSON",ResponseErrorType.MALFORMED_JSON,1,"{");
        failure("Unquoted fields",ResponseErrorType.MALFORMED_JSON,1,"{choices:[{message:{content:'secret'}}]}");
        failure("Trailing data",ResponseErrorType.MALFORMED_JSON,1,VALID+" trailing");
        failure("Array root",ResponseErrorType.UNEXPECTED_FORMAT,1,"[]");
        failure("Empty choices",ResponseErrorType.UNEXPECTED_FORMAT,1,"{\"choices\":[]}");
        failure("Numeric content",ResponseErrorType.UNEXPECTED_FORMAT,1,"{\"choices\":[{\"message\":{\"content\":42}}]}");
        failure("Refusal",ResponseErrorType.UNEXPECTED_FORMAT,1,"{\"choices\":[{\"message\":{\"content\":null,\"refusal\":\"declined\"}}]}");
        failure("Tool only",ResponseErrorType.UNEXPECTED_FORMAT,1,"{\"choices\":[{\"message\":{\"content\":null,\"tool_calls\":[{}]}}]}");
        failure("Empty truncated",ResponseErrorType.UNEXPECTED_FORMAT,1,NULL.replace("stop","length"));
        failure("Content filtered",ResponseErrorType.UNEXPECTED_FORMAT,1,NULL.replace("stop","content_filter"));
        failure("Provider error",ResponseErrorType.UNEXPECTED_FORMAT,1,"{\"error\":{\"message\":\"synthetic\"}}");
        failure("Malformed message",ResponseErrorType.UNEXPECTED_FORMAT,1,"{\"choices\":[{\"message\":null}]}");
        interrupted();
        semantic("exhausted null",false,3,NULL);
        semantic("persistent whitespace",false,3,BLANK);
        semantic("think only",false,1,THINK);
        semantic("successful retry",true,2,NULL,VALID);
        System.out.println("RESPONSE AND SEMANTIC REGRESSION TESTS PASSED");
    }
}
