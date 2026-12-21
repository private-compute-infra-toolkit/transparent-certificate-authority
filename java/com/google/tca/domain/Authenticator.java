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

package com.google.tca.domain;

/**
 * Authenticates a raw {@code Authorization} header value into a verified {@link CallerIdentity}.
 */
@FunctionalInterface
public interface Authenticator {

  /**
   * Authenticates the given raw {@code Authorization} header value.
   *
   * @throws AuthenticationException if the credentials are invalid or authentication fails.
   */
  CallerIdentity authenticate(String authorizationHeader);
}
