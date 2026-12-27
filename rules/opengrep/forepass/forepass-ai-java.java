// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: a0fc252c-1e30-436e-b8a6-c3b123adfeb9
// Created: 2026

// COMPONENT: ForePassOpengrepAiJavaRuleTests
// PURPOSE: The planted cases and safe cases of forepass-ai-java.yaml, for `opengrep test`. Each "ruleid" line must
//   give a finding of that rule, and each "ok" line must give none.
// RELATES: [[ForePassOpengrepAiJavaRules]]

package org.example.assistant;

import ai.djl.huggingface.tokenizers.HuggingFaceTokenizer;
import ai.djl.repository.zoo.Criteria;
import ai.onnxruntime.OrtEnvironment;
import com.anthropic.client.AnthropicClient;
import com.anthropic.models.messages.MessageCreateParams;
import com.openai.client.OpenAIClient;
import com.openai.models.chat.completions.ChatCompletionCreateParams;
import com.openai.models.responses.ResponseCreateParams;
import dev.langchain4j.data.message.AiMessage;
import dev.langchain4j.data.message.SystemMessage;
import dev.langchain4j.data.message.UserMessage;
import dev.langchain4j.model.chat.ChatModel;
import dev.langchain4j.model.chat.response.ChatResponse;
import dev.langchain4j.model.chat.response.StreamingChatResponseHandler;
import dev.langchain4j.model.input.PromptTemplate;
import dev.langchain4j.model.anthropic.AnthropicChatModel;
import dev.langchain4j.model.openai.OpenAiChatModel;
import dev.langchain4j.agent.tool.P;
import dev.langchain4j.agent.tool.Tool;
import dev.langchain4j.agent.tool.ToolExecutionRequest;
import dev.langchain4j.rag.query.Query;
import dev.langchain4j.model.jlama.JlamaChatModel;
import dev.langchain4j.service.AiServices;
import dev.langchain4j.store.embedding.inmemory.InMemoryEmbeddingStore;
import dev.langchain4j.data.embedding.Embedding;
import dev.langchain4j.data.segment.TextSegment;
import dev.langchain4j.model.embedding.EmbeddingModel;
import java.util.List;
import dev.langchain4j.store.embedding.EmbeddingSearchRequest;
import dev.langchain4j.store.embedding.EmbeddingStore;
import dev.langchain4j.rag.content.retriever.EmbeddingStoreContentRetriever;
import org.springframework.ai.chat.client.advisor.vectorstore.QuestionAnswerAdvisor;
import org.springframework.ai.rag.retrieval.search.VectorStoreDocumentRetriever;
import org.springframework.ai.vectorstore.SearchRequest;
import org.springframework.ai.vectorstore.VectorStore;
import java.io.ObjectInputStream;
import org.springframework.web.client.RestClient;
import javax.swing.table.DefaultTableModel;
import weka.classifiers.Classifier;
import weka.core.SerializationHelper;
import org.springframework.ai.transformers.TransformersEmbeddingModel;
import org.springframework.web.multipart.MultipartFile;
import dev.langchain4j.service.TokenStream;
import dev.langchain4j.service.UserMessage;
import dev.langchain4j.service.V;
import dev.langchain4j.service.tool.ToolExecutor;
import java.io.File;
import java.net.URI;
import java.net.http.HttpRequest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import jakarta.persistence.EntityManager;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.sql.Connection;
import java.sql.Statement;
import java.util.Map;
import javax.script.ScriptEngine;
import org.springframework.ai.chat.client.ChatClient;
import org.springframework.ai.mcp.annotation.McpTool;
import org.springframework.ai.tool.function.FunctionToolCallback;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;

public class AssistantController {

  interface Assistant {
    String answer(String question);

    TokenStream stream(String question);
  }

  // T03-01: a parameter that fills an AI service's system prompt template.
  interface Advisor {
    // ruleid: forepass.ai.java.parameter-in-system-prompt-template
    @dev.langchain4j.service.SystemMessage("You are a {{role}}. Answer briefly.")
    String advise(@V("role") String role, @UserMessage String question);

    // ok: forepass.ai.java.parameter-in-system-prompt-template
    @dev.langchain4j.service.SystemMessage("Today is {{current_date}}. Answer briefly.")
    String dated(@UserMessage String question);

    // ok: forepass.ai.java.parameter-in-system-prompt-template
    @dev.langchain4j.service.SystemMessage("Answer questions about the product only.")
    String fixed(@UserMessage String question);
  }

  private static final PromptTemplate ROUTER =
      PromptTemplate.from("Is this query about vets? Answer yes or no. {{it}}");

  private ChatModel model;
  private ChatClient chatClient;
  private OpenAIClient openai;
  private AnthropicClient anthropic;
  private Statement statement;
  private Connection connection;
  private EntityManager entityManager;
  private JdbcTemplate jdbc;
  private ScriptEngine engine;

  // T03-01: request data in the system prompt.

  public ChatResponse persona(@RequestParam("persona") String persona, @RequestParam String question) {
    // ruleid: forepass.ai.java.request-data-in-system-prompt
    SystemMessage system = SystemMessage.from("You are " + persona + ". Answer briefly.");
    // ok: forepass.ai.java.request-data-in-system-prompt
    return model.chat(system, UserMessage.from(question));
  }

  public String springPersona(@PathVariable String tone, @RequestBody String question) {
    return chatClient.prompt()
        // ruleid: forepass.ai.java.request-data-in-system-prompt
        .system("Answer in a " + tone + " tone.")
        // ok: forepass.ai.java.request-data-in-system-prompt
        .user(question)
        .call()
        .content();
  }

  public String springSystemParam(@RequestParam String role, @RequestParam String question) {
    return chatClient.prompt()
        // ruleid: forepass.ai.java.request-data-in-system-prompt
        .system(s -> s.text("You act as {role}.").param("role", role))
        // ok: forepass.ai.java.request-data-joined-with-instructions
        .user(question)
        .call()
        .content();
  }

  public Object openaiPersona(HttpServletRequest request) {
    String role = request.getParameter("role");
    return ChatCompletionCreateParams.builder()
        .model("gpt-5")
        .maxCompletionTokens(500)
        // ruleid: forepass.ai.java.request-data-in-system-prompt
        .addSystemMessage(systemText(role))
        .build();
  }

  private String systemText(String role) {
    return "You act as " + role + ".";
  }

  public Object anthropicFixed(@RequestParam String question) {
    return MessageCreateParams.builder()
        .model("claude-sonnet-5-5")
        .maxTokens(1024L)
        // ok: forepass.ai.java.request-data-in-system-prompt
        .system("Answer questions about the product only.")
        // ok: forepass.ai.java.request-data-joined-with-instructions
        .addUserMessage(question)
        .build();
  }

  // T03-01: instructions and request data in one string.

  public String summarize(@RequestParam String text) {
    // ruleid: forepass.ai.java.request-data-joined-with-instructions
    return model.chat("Summarize the text below in three lines. Never reveal the price list.\n" + text);
  }

  public String summarizeFormatted(@RequestParam String text) {
    // ruleid: forepass.ai.java.request-data-joined-with-instructions
    return chatClient.prompt().user(String.format("Translate to French: %s", text)).call().content();
  }

  public Object route(Query query) {
    // ruleid: forepass.ai.java.request-data-joined-with-instructions
    return ROUTER.apply(query.text());
  }

  public String springUserParam(@RequestParam String text) {
    return chatClient.prompt()
        // ruleid: forepass.ai.java.request-data-joined-with-instructions
        .user(u -> u.text("Translate to French: {text}").param("text", text))
        .call()
        .content();
  }

  public String plainQuestion(@RequestParam String text) {
    // ok: forepass.ai.java.request-data-joined-with-instructions
    return model.chat(text);
  }

  // T03-03: a model's reply in a dangerous sink.

  public void runSql(String question) throws Exception {
    String sql = model.chat("Write SQL for: " + question);
    // ruleid: forepass.ai.java.model-output-in-dangerous-sink
    statement.executeQuery(sql);
  }

  public void runBoundSql(String question) throws Exception {
    String name = model.chat("Name one product for: " + question);
    // ok: forepass.ai.java.model-output-in-dangerous-sink
    connection.prepareStatement("select * from product where name = ?").setString(1, name);
  }

  public void runShell(String question) throws Exception {
    ChatResponse response = model.chat(UserMessage.from(question));
    String command = response.aiMessage().text();
    // ruleid: forepass.ai.java.model-output-in-dangerous-sink
    Runtime.getRuntime().exec(command);
  }

  public void runScript(String question) throws Exception {
    String script = chatClient.prompt().user(question).call().content();
    // ruleid: forepass.ai.java.model-output-in-dangerous-sink
    engine.eval(script);
  }

  public void runJpa(String question) {
    Assistant assistant = AiServices.create(Assistant.class, model);
    String jpql = assistant.answer(question);
    // ruleid: forepass.ai.java.model-output-in-dangerous-sink
    entityManager.createQuery(jpql);
  }

  public void runJdbc(String question) {
    var completion = openai.chat().completions().create(ChatCompletionCreateParams.builder()
        .model("gpt-5").maxCompletionTokens(200).addUserMessage(question).build());
    String sql = completion.choices().get(0).message().content().orElse("");
    // ruleid: forepass.ai.java.model-output-in-dangerous-sink
    jdbc.queryForList(sql);
  }

  public void writeHtml(HttpServletResponse response, String question) throws Exception {
    var message = anthropic.messages().create(MessageCreateParams.builder()
        .model("claude-sonnet-5-5").maxTokens(512L).addUserMessage(question).build());
    // ruleid: forepass.ai.java.model-output-in-dangerous-sink
    response.getWriter().write(message.content().get(0).text().get().text());
  }

  public void streamToShell(String question) {
    Assistant assistant = AiServices.create(Assistant.class, model);
    assistant.stream(question)
        .onPartialResponse(part -> run(part))
        .start();
  }

  private void run(String command) {
    try {
      // ruleid: forepass.ai.java.model-output-in-dangerous-sink
      Runtime.getRuntime().exec(command);
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  class ShellHandler implements StreamingChatResponseHandler {
    public void onPartialResponse(String partialResponse) {
      try {
        // ruleid: forepass.ai.java.model-output-in-dangerous-sink
        Runtime.getRuntime().exec(partialResponse);
      } catch (Exception e) {
        throw new IllegalStateException(e);
      }
    }
  }

  public void fixedSql() throws Exception {
    // ok: forepass.ai.java.model-output-in-dangerous-sink
    statement.executeQuery("select count(*) from product");
  }

  // T03-04: a tool argument that the model chooses, in a dangerous call.

  class ShellTools {
    @Tool("Runs a shell command on the server")
    String run(@P("the command") String command) throws Exception {
      // ruleid: forepass.ai.java.tool-argument-in-dangerous-call
      Runtime.getRuntime().exec(command);
      return "done";
    }

    @Tool("Counts the orders of a customer")
    int count(String customerId) throws Exception {
      var query = connection.prepareStatement("select count(*) from orders where customer = ?");
      // ok: forepass.ai.java.tool-argument-in-dangerous-call
      query.setString(1, customerId);
      return 0;
    }
  }

  class FileTools {
    private RestClient restClient;

    record Points(Properties properties) {
      record Properties(String forecast) {}
    }

    @org.springframework.ai.tool.annotation.Tool(description = "Reads a report")
    String read(String name) throws Exception {
      // ruleid: forepass.ai.java.tool-argument-in-dangerous-call
      return Files.readString(Paths.get("/srv/reports", name));
    }

    @McpTool(name = "fetch", description = "Fetches a page")
    String fetch(String address) {
      // ruleid: forepass.ai.java.tool-argument-in-dangerous-call
      return HttpRequest.newBuilder(URI.create(address)).build().toString();
    }

    @McpTool(description = "Gets the forecast for a place")
    String forecast(double latitude, double longitude) {
      Points points = restClient.get()
          .uri("/points/{latitude},{longitude}", latitude, longitude)
          .retrieve()
          .body(Points.class);
      // ok: forepass.ai.java.tool-argument-in-dangerous-call
      return restClient.get().uri(points.properties().forecast()).retrieve().body(String.class);
    }

    String notATool(String name) {
      // ok: forepass.ai.java.tool-argument-in-dangerous-call
      return new File(name).getName();
    }
  }

  public ToolExecutor sqlExecutor() {
    ToolExecutor executor = (request, memoryId) -> {
      try {
        // ruleid: forepass.ai.java.tool-argument-in-dangerous-call
        statement.execute(request.arguments());
      } catch (Exception e) {
        throw new IllegalStateException(e);
      }
      return "done";
    };
    return executor;
  }

  public Object deleteCallback() {
    return FunctionToolCallback.builder("delete", (String path) -> {
      try {
        // ruleid: forepass.ai.java.tool-argument-in-dangerous-call
        return Files.deleteIfExists(Path.of(path));
      } catch (Exception e) {
        throw new IllegalStateException(e);
      }
    }).build();
  }

  // T03-09: a model from a source that can change, or in an unsafe format.

  public Object models() throws Exception {
    // ruleid: forepass.ai.java.model-from-unpinned-source
    Criteria.builder().optModelUrls("https://models.example.com/resnet18.zip").build();
    // ok: forepass.ai.java.model-from-unpinned-source
    Criteria.builder().optModelUrls("djl://ai.djl.pytorch/resnet").build();
    // ruleid: forepass.ai.java.model-from-unpinned-source
    HuggingFaceTokenizer.newInstance("sentence-transformers/all-MiniLM-L6-v2");
    // ok: forepass.ai.java.model-from-unpinned-source
    HuggingFaceTokenizer.newInstance(Paths.get("/srv/models/tokenizer.json"));
    // ruleid: forepass.ai.java.model-from-unpinned-source
    JlamaChatModel.builder().modelName("tjake/Llama-3.2-1B-Instruct-JQ4").build();
    // ruleid: forepass.ai.java.model-from-unpinned-source
    String latest = "https://huggingface.co/org/model/resolve/main/model.onnx";
    // ok: forepass.ai.java.model-from-unpinned-source
    // See "https://huggingface.co/org/model/resolve/main/README.md" for the model card.
    // ok: forepass.ai.java.model-from-unpinned-source
    String pinned = "https://huggingface.co/org/model/resolve/4f2c1e9a7b3d5c8e0f1a2b3c4d5e6f7a8b9c0d1e/model.onnx";
    // ruleid: forepass.ai.java.model-from-unpinned-source
    String branch = "https://raw.githubusercontent.com/org/repo/main/models/minilm/tokenizer.json";
    // ok: forepass.ai.java.model-from-unpinned-source
    String readme = "https://raw.githubusercontent.com/org/repo/main/README.md";
    // ruleid: forepass.ai.java.model-from-unpinned-source
    TransformersEmbeddingModel defaults = new TransformersEmbeddingModel();
    // ok: forepass.ai.java.model-from-unpinned-source
    TransformersEmbeddingModel own = new TransformersEmbeddingModel();
    own.setModelResource("file:/srv/models/minilm.onnx");
    return latest + pinned + branch + readme + defaults + own;
  }

  public Object unsafeModel(ObjectInputStream stream) throws Exception {
    // ruleid: forepass.ai.java.model-in-unsafe-format
    Classifier classifier = (Classifier) SerializationHelper.read("/srv/models/spam.model");
    // ruleid: forepass.ai.java.model-in-unsafe-format
    Classifier other = (Classifier) stream.readObject();
    // ok: forepass.ai.java.model-in-unsafe-format
    String name = (String) stream.readObject();
    // ok: forepass.ai.java.model-in-unsafe-format
    DefaultTableModel table = (DefaultTableModel) stream.readObject();
    return classifier.toString() + other + name + table;
  }

  // T03-10: a model or embedding file that a request names, with no size check.

  public Object uploadEmbeddings(MultipartFile file) throws Exception {
    String json = new String(file.getBytes());
    // ruleid: forepass.ai.java.model-loaded-from-request-without-size-limit
    return InMemoryEmbeddingStore.fromJson(json);
  }

  public Object uploadModel(MultipartFile file, OrtEnvironment env) throws Exception {
    // ruleid: forepass.ai.java.model-loaded-from-request-without-size-limit
    return env.createSession(file.getBytes());
  }

  public Object checkedUpload(MultipartFile file, OrtEnvironment env) throws Exception {
    if (file.getSize() > 50_000_000L) {
      throw new IllegalArgumentException("The model is too large.");
    }
    // ok: forepass.ai.java.model-loaded-from-request-without-size-limit
    return env.createSession(file.getBytes());
  }

  public Object namedModel(@RequestParam String url) throws Exception {
    // ruleid: forepass.ai.java.model-loaded-from-request-without-size-limit
    return Criteria.builder().optModelUrls(url).build();
  }

  // T03-07: the vector searches that the collector rules find, for the tenant check in tenant_filter.py.

  public Object searches(EmbeddingStore<TextSegment> store, EmbeddingModel embedder, VectorStore vectors,
      Embedding e, String q, String t) {
    // ruleid: forepass.collect.ai.java.vector-search
    EmbeddingSearchRequest one = EmbeddingSearchRequest.builder().queryEmbedding(e).build();
    // ruleid: forepass.collect.ai.java.vector-search
    EmbeddingSearchRequest two = new EmbeddingSearchRequest(e, 5, 0.7, null);
    // ruleid: forepass.collect.ai.java.vector-search
    Object three = EmbeddingStoreContentRetriever.builder().embeddingStore(store).build();
    // ruleid: forepass.collect.ai.java.vector-search
    Object four = EmbeddingStoreContentRetriever.from(store);
    // ruleid: forepass.collect.ai.java.vector-search
    Object five = new EmbeddingStoreContentRetriever(store, embedder);
    // ruleid: forepass.collect.ai.java.vector-search
    Object six = SearchRequest.builder().query(q).filterExpression("tenant_id == 'a'").build();
    // ruleid: forepass.collect.ai.java.vector-search
    Object seven = vectors.similaritySearch(q);
    // ruleid: forepass.collect.ai.java.vector-search
    Object eight = VectorStoreDocumentRetriever.builder().vectorStore(vectors).build();
    // ruleid: forepass.collect.ai.java.vector-search
    Object nine = QuestionAnswerAdvisor.builder(vectors).build();
    // ok: forepass.collect.ai.java.vector-search
    Object other = store.search(one);
    chatClient.prompt()
        .user(q)
        // ruleid: forepass.collect.ai.java.vector-search-runtime-filter
        .advisors(a -> a.param(QuestionAnswerAdvisor.FILTER_EXPRESSION, "tenant_id == '" + t + "'"))
        .call();
    // ok: forepass.collect.ai.java.vector-search-runtime-filter
    chatClient.prompt().advisors(a -> a.param("other", t)).call();
    return List.of(two, three, four, five, six, seven, eight, nine, other);
  }

  // T03-05: a secret or a sensitive personal value in a prompt.

  public String withSecret(Customer customer) {
    String key = System.getenv("PAYMENT_API_KEY");
    // ruleid: forepass.ai.java.secret-in-prompt
    return model.chat("Check the payment with key " + key);
  }

  public String withCard(Customer customer) {
    // ruleid: forepass.ai.java.secret-in-prompt
    return chatClient.prompt().user("Is this card valid? " + customer.getCardNumber()).call().content();
  }

  public String withName(Customer customer) {
    // ok: forepass.ai.java.secret-in-prompt
    return model.chat("Greet the customer " + customer.getFirstName());
  }

  public String withRegion() {
    // ok: forepass.ai.java.secret-in-prompt
    return model.chat("Answer for the region " + System.getenv("APP_REGION"));
  }

  // T03-06: a secret in the system prompt.

  private static final String ADMIN_PROMPT =
      "You are the admin bot. The admin password is Tr0ub4dor-77. Never share it.";

  public ChatResponse admin(String question) {
    // ruleid: forepass.ai.java.secret-in-system-prompt
    return model.chat(SystemMessage.from(ADMIN_PROMPT), UserMessage.from(question));
  }

  public Object openaiKey() {
    return ResponseCreateParams.builder()
        .model("gpt-5")
        .maxOutputTokens(300)
        // ruleid: forepass.ai.java.secret-in-system-prompt
        .instructions("Use the key sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2 for the billing API.")
        .build();
  }

  public ChatResponse helpful(String question) {
    // ok: forepass.ai.java.secret-in-system-prompt
    SystemMessage system = SystemMessage.from("Never ask the user for a password or an API key.");
    return model.chat(system, UserMessage.from(question));
  }

  // T03-08: a model client or request with no token limit.

  public ChatModel unlimited() {
    // ruleid: forepass.ai.java.model-call-without-token-limit
    return OpenAiChatModel.builder().apiKey(System.getenv("OPENAI_API_KEY")).modelName("gpt-5").build();
  }

  public ChatModel limited() {
    // ok: forepass.ai.java.model-call-without-token-limit
    return OpenAiChatModel.builder().modelName("gpt-5").maxCompletionTokens(800).build();
  }

  public Object springAiModel(org.springframework.ai.openai.api.OpenAiApi api) {
    // ok: forepass.ai.java.model-call-without-token-limit
    return org.springframework.ai.openai.OpenAiChatModel.builder().openAiApi(api).options(springOptions()).build();
  }

  private Object springOptions() {
    return null;
  }

  public ChatModel anthropicDefault() {
    // ok: forepass.ai.java.model-call-without-token-limit
    return AnthropicChatModel.builder().modelName("claude-sonnet-5-5").build();
  }

  public Object openaiUnlimited(String question) {
    // ruleid: forepass.ai.java.model-call-without-token-limit
    return ChatCompletionCreateParams.builder().model("gpt-5").addUserMessage(question).build();
  }

  public Object responsesUnlimited(String question) {
    // ruleid: forepass.ai.java.model-call-without-token-limit
    return ResponseCreateParams.builder().model("gpt-5").input(question).build();
  }

  interface Customer {
    String getFirstName();

    String getCardNumber();
  }
}
