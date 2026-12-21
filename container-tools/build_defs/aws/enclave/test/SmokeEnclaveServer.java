/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

/** Minimal HTTP server for smoke-testing container-tools inside an AWS Nitro Enclave. */
public final class SmokeEnclaveServer {
  private static final int PORT = 50051;
  private static final String DEFAULT_URL = "https://www.google.com";

  private SmokeEnclaveServer() {}

  public static void main(String[] args) throws IOException {
    URI targetUri = URI.create(args.length > 0 ? args[0] : DEFAULT_URL);
    if (!"https".equalsIgnoreCase(targetUri.getScheme())) {
      throw new IllegalArgumentException("Target URL must use https scheme: " + targetUri);
    }

    HttpClient client =
        HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();
    HttpRequest outboundReq =
        HttpRequest.newBuilder(targetUri).timeout(Duration.ofSeconds(8)).GET().build();

    HttpServer server = HttpServer.create(new InetSocketAddress(PORT), 0);
    server.createContext(
        "/",
        exchange -> {
          int status = 500;
          String body;
          try {
            HttpResponse<Void> resp =
                client.send(outboundReq, HttpResponse.BodyHandlers.discarding());
            if (resp.statusCode() >= 200 && resp.statusCode() < 400) {
              status = 200;
              body = "ok\n";
            } else {
              body = String.format("upstream_status=%d%n", resp.statusCode());
            }
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            body = "interrupted\n";
          } catch (IOException | RuntimeException e) {
            System.err.println("SmokeEnclaveServer outbound check failed: " + e);
            body = "outbound_error\n";
          }
          byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(status, bytes.length);
          try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
          }
        });
    server.start();
  }
}
