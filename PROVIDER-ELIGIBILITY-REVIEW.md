# Additional no-auth provider eligibility review

## Decision

Nine additional candidates were reviewed against the package's keyless-access, enforceable quota, privacy, and ordinary multi-tenant gateway criteria. **None qualifies for a built-in anonymous chat route.** All require an account credential, bearer token, or authenticated project for generation. Free plans, promotional credits, free model variants, and OpenAI-compatible endpoints do not change that. Several also have independent problems with provider-side limits, data handling, or public proxy/resale terms.

Keep the existing reviewed no-key routes (Wikimedia LiftWing and AI Horde) as the only built-in defaults. Do not add any of these candidates to `ORION_NOAUTH_PROVIDERS`. Provider IDs remain private in ordinary gateway output; only attribution explicitly required by a service is exposed. No prompts were sent to these candidates as part of this review.

## Candidate findings and official sources

### Hugging Face Inference Providers — not eligible

Requires a personal HF bearer token and paid credits/PRO; there is no documented anonymous generation route or shared anonymous quota. HF's routing privacy statements defer to the selected downstream inference provider, and public gateway/resale permission is not established in the reviewed terms.

- [Chat completion task](https://huggingface.co/docs/inference-providers/en/tasks/chat-completion)
- [Quicktour](https://huggingface.co/docs/inference-providers/en/quicktour)
- [Pricing](https://huggingface.co/docs/inference-providers/pricing)
- [Security and compliance](https://huggingface.co/docs/inference-providers/security)
- [Hub security tokens](https://huggingface.co/docs/hub/en/security-tokens)
- [Privacy policy](https://huggingface.co/privacy)
- [Terms of service](https://huggingface.co/terms-of-service)
- [Supplemental terms](https://cdn-media.huggingface.co/landing/assets/Supplemental+Terms.pdf)
- [Inference Services Supplemental Terms](https://cdn-media.huggingface.co/landing/assets/Supplemental+Terms+-+Inference+Services.pdf)
- [Inference Providers overview](https://huggingface.co/docs/inference-providers/index)

### OpenRouter — not eligible

Requires bearer authentication. Free-model quotas are account/key-linked, and provider data handling varies. Its terms prohibit resale of API access to models, creating a separate blocker for a public multi-tenant gateway absent written permission.

- [Chat completion API](https://openrouter.ai/docs/api/api-reference/chat/create-a-chat-completion)
- [Authentication](https://openrouter.ai/docs/api-reference/authentication)
- [Limits](https://openrouter.ai/docs/api_reference/limits)
- [Pricing](https://openrouter.ai/pricing)
- [Privacy](https://openrouter.ai/privacy)
- [Terms](https://openrouter.ai/terms)

### Google Gemini API — not eligible

Requires a Google Cloud project and API key. Unpaid prompts and responses may be used for product/ML improvement and human review; project quotas are not anonymous shared budgets. The reviewed API terms also restrict sublicensing and API-substitute clients offered to third parties.

- [GenerateContent API](https://ai.google.dev/api/generate-content)
- [API key setup](https://ai.google.dev/gemini-api/docs/api-key)
- [Rate limits](https://ai.google.dev/gemini-api/docs/rate-limits)
- [Pricing](https://ai.google.dev/gemini-api/docs/pricing)
- [Gemini API terms](https://ai.google.dev/gemini-api/terms)
- [Google API terms](https://developers.google.com/terms)
- [OpenAI compatibility](https://ai.google.dev/gemini-api/docs/openai)
- [Google privacy policy](https://policies.google.com/privacy)

### DeepInfra — not eligible

Requires a Dashboard-issued API key; no anonymous tier or shared anonymous quota is documented. Its terms restrict third-party availability/resale unless expressly permitted by agreement or service order.

- [Chat overview](https://docs.deepinfra.com/chat/overview)
- [Quickstart](https://docs.deepinfra.com/quickstart)
- [Authentication](https://docs.deepinfra.com/account/authentication)
- [Rate limits](https://docs.deepinfra.com/account/rate-limits)
- [Data privacy](https://docs.deepinfra.com/account/data-privacy)
- [Privacy policy](https://deepinfra.com/privacy)
- [Terms](https://deepinfra.com/terms)
- [Pricing](https://deepinfra.com/pricing)
- [Documentation index](https://docs.deepinfra.com)

### Cerebras Inference — not eligible

Requires an API key. Its free trial is account-based, temporary, and requires a payment method; published quotas apply to authenticated organizations, not anonymous callers.

- [Inference documentation](https://inference-docs.cerebras.ai/)
- [Authentication](https://inference-docs.cerebras.ai/api-reference/authentication)
- [OpenAI compatibility](https://inference-docs.cerebras.ai/resources/openai)
- [Rate limits](https://inference-docs.cerebras.ai/support/rate-limits)
- [Pricing](https://inference-docs.cerebras.ai/support/pricing)
- [Model overview](https://inference-docs.cerebras.ai/models/overview)
- [Policies](https://inference-docs.cerebras.ai/support/policies)
- [Privacy policy](https://www.cerebras.ai/privacy-policy)
- [Terms of service](https://www.cerebras.ai/terms-of-service)

### SambaNova Cloud — not eligible

Requires an account and API key. Published free quotas are per authenticated user/model, not anonymous shared capacity. Terms restrict resale and service-bureau use absent consent; the reviewed privacy text does not clearly establish API prompt/response handling, and listed models are marked preview/evaluation-only.

- [API overview](https://docs.sambanova.ai/docs/en/api-reference/overview)
- [Quickstart](https://docs.sambanova.ai/docs/en/get-started/quickstart)
- [OpenAI compatibility](https://docs.sambanova.ai/docs/en/features/openai-compatibility)
- [Model rate limits](https://docs.sambanova.ai/docs/en/models/rate-limits)
- [Chat completions API](https://docs.sambanova.ai/docs/api-reference/chat-completions)
- [Plans and billing](https://cloud.sambanova.ai/plans/billing)
- [Privacy policy](https://sambanova.ai/privacy-policy)
- [Cloud end-user license agreement](https://sambanova.ai/cloud-end-user-license-agreement)

### Mistral AI API — not eligible

Requires an API key and paid API access. No finite shared anonymous quota is published; default chat inputs/outputs can be retained for 30 rolling days, with zero-data-retention requiring approval. Terms do not establish anonymous shared-key gateway use.

- [Chat endpoint](https://docs.mistral.ai/api/endpoint/chat)
- [Quickstart](https://docs.mistral.ai/inference/quickstarts/send-your-first-request)
- [API keys](https://docs.mistral.ai/admin/identity-access/api-keys)
- [Usage limits](https://docs.mistral.ai/admin/billing-usage/usage-limits)
- [Pricing](https://docs.mistral.ai/inference/pricing)
- [Chat completion guide](https://docs.mistral.ai/inference/conversations/chat-completion)
- [Privacy policy](https://legal.mistral.ai/terms/privacy-policy)
- [Zero data retention](https://docs.mistral.ai/admin/monitor-comply/zero-data-retention)
- [Commercial terms](https://legal.mistral.ai/terms/commercial-terms-of-service)
- [Additional terms](https://legal.mistral.ai/terms/additional-terms)
- [Usage policy](https://legal.mistral.ai/terms/usage-policy)
- [Mistral terms](https://mistral.ai/terms/)

### Fireworks AI — not eligible

Requires a bearer API key; limits are adaptive and account/model-specific rather than an anonymous shared pool. General terms restrict resale/distribution to external users absent authorization, even though the documented Chat Completions privacy posture is comparatively favorable.

- [Chat completions API](https://docs.fireworks.ai/api-reference/post-chatcompletions)
- [Quickstart](https://docs.fireworks.ai/getting-started/quickstart)
- [Serverless rate limits](https://docs.fireworks.ai/serverless/rate-limits)
- [Pricing](https://fireworks.ai/pricing)
- [Data handling](https://docs.fireworks.ai/guides/security_compliance/data_handling)
- [Privacy policy](https://fireworks.ai/privacy-policy)
- [Terms of service](https://fireworks.ai/terms-of-service)

### Pollinations current generation API — not eligible as no-auth chat

The current `gen.pollinations.ai` generation API requires a key; zero-price models and limits are account/key-linked. Its separately documented legacy keyless Free API Classic route is for images, not chat/text. Community-model privacy is provider-dependent. Existing Pollinations support therefore remains credentialed BYOK only.

- [Quick start](https://gen.pollinations.ai/docs/tag/quick-start)
- [Text API](https://gen.pollinations.ai/docs/tag/text)
- [Pricing](https://gen.pollinations.ai/docs/tag/pricing)
- [Privacy](https://pollinations.ai/privacy)
- [Terms](https://pollinations.ai/terms)

## Operational consequence

The reviewed endpoints are often OpenAI-compatible, and an operator could technically proxy some of them with a key. That does not meet this package's no-auth route criteria. Keep the reviewed current routes' existing per-provider quotas, privacy disclosures, attribution, and generic response traces unchanged; revisit any rejected candidate only after its anonymous-access entitlement, shared-limit enforcement, privacy terms, and ordinary gateway permission are documented.