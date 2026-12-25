# AI (experimental)

> This is new. The options below may still change. [Tell us](https://github.com/svviitzerland/nginr/issues) how it works for you.

One address for all your AI models. Your apps talk to nginr, and nginr talks to Claude, GPT, Gemini or the model on your own machine. If one of them is down, the next one answers.

```nginr
ai.example.com {
	ai
}
```

That is all the config needs. The rest is a few commands, and each one works at once without a restart.

```sh
nginr ai add anthropic      # asks for your key, checks it and keeps it encrypted
nginr ai add openai
nginr ai add openrouter     # hundreds of models with one key
nginr ai key web            # generates a key for your app and shows how to use it
nginr ai list               # what there is and whether it works
```

In a container it is `docker exec -it nginr nginr ai add anthropic`.

Your app needs the address, its key and the name of a model.

```sh
# whatever uses the OpenAI SDK
export OPENAI_BASE_URL=https://ai.example.com/v1
export OPENAI_API_KEY=nginr-...

# whatever uses the Anthropic SDK
export ANTHROPIC_BASE_URL=https://ai.example.com
export ANTHROPIC_API_KEY=nginr-...
```

Every model of a provider you added is there as `<provider>/<model>`, such as `anthropic/claude-opus-5-6` or `openrouter/openai/gpt-4o`. nginr does not guess. With a name alone the app is told which ones there are, because the same model can have another price somewhere else.

It fits into a site you already have. `ai` takes only the paths listed [below](#what-works), the rest goes to your files or your app.

## Any app with any model

There are two languages in use, the one of OpenAI and the one of Anthropic. Everybody else speaks one of them. An app can use either with every model, nginr translates where it has to, also in streams and with tools and pictures. Where both sides speak the same, everything goes through as it is.

| Name | Speaks | Key |
|---|---|---|
| `anthropic` | Anthropic | `ANTHROPIC_API_KEY` |
| `openai` | OpenAI | `OPENAI_API_KEY` |
| `openrouter` | both, that of Anthropic for the models of Anthropic | `OPENROUTER_API_KEY` |
| `gemini` | OpenAI | `GEMINI_API_KEY` |
| `groq` | OpenAI | `GROQ_API_KEY` |
| `mistral` | OpenAI | `MISTRAL_API_KEY` |
| `deepseek` | OpenAI | `DEEPSEEK_API_KEY` |
| `xai` | OpenAI | `XAI_API_KEY` |
| `together` | OpenAI | `TOGETHER_API_KEY` |
| `ollama` | both | none, it is asked at `localhost:11434` |

Anything else, such as vLLM or llama.cpp, needs only its address. With several, each request goes to the one that has the least to do.

```sh
nginr ai add gpu http://10.0.0.5:8000 http://10.0.0.6:8000
nginr ai add ollama http://10.0.0.7:11434    # a known one at another address
nginr ai add openai --name openai-work       # a second account
```

A server that speaks the language of Anthropic needs `--format anthropic`, or `--format openai,anthropic` for both.

## One name for several models

```sh
nginr ai model smart anthropic/claude-opus-5-6 openrouter/openai/gpt-4o ollama/qwen3
```

Your app asks for `smart`. The targets are tried in the order you write them.

- The next one is asked after no connection, no answer in time, 408, 429, any 5xx, or when the provider does not accept your key. The one that failed is left alone for 10 seconds, or as long as it says itself.
- A mistake in the request, such as a prompt that is too long, goes back to the app. No other target is asked.
- Once a stream has begun it stays where it is. If it breaks off, the app gets an error and not half an answer that looks whole.

The second one can cost more than the first. The metrics and the access log show who answered.

## Limits

```sh
nginr ai key web --limit 1M/day --models smart
nginr ai key web --remove
```

A key without `--models` can use every model, also the expensive ones. `--models 'ollama/*'` is everything of one provider. An app with such a key can not send what would bring in other models, such as `models`, `preset` and `plugins` of OpenRouter.

`1M/day` are tokens, in and out together. `60r/m` are requests. A day starts at midnight UTC. What a request takes is known only when it is done, so the last one can go over the limit.

The counts survive a restart. They are saved every 10 seconds, so after a crash a few seconds are missing. Each server counts for itself (yet).

## What keeps it safe

- Without a key nobody gets in. `public` in the config turns that off, for a site that is protected in another way.
- The keys of your providers are encrypted on disk with AES-256-GCM. They never reach an app, and they are not in the logs, not in error messages and not in the admin API.
- Of the keys for your apps nginr keeps only a hash.
- An app can not choose where a request goes. Only you set that, and redirects are not followed.
- Headers and cookies of the app stay at nginr, and so do those of the provider.
- What people ask and what they get is not logged. The access log shows which key asked and who answered.

The encryption helps when a file gets out, such as in a backup. It does not help against somebody who is root on the server, because nginr has to be able to read the keys itself. The secret that opens them is in `secret.key` next to `saved.json` in the data directory. To keep it somewhere else, write one with `openssl rand -hex 32` into a file and name that file in `NGINR_SECRET_FILE`. If it is lost you have to add the keys of your providers again. The keys of your apps go on working.

If the site has a [`waf`](security.md), questions about code can look like an attack to it. Leave it off for this site, the keys protect it.

## What works

| Path | |
|---|---|
| `/v1/chat/completions` | Every model |
| `/v1/messages` | Every model |
| `/v1/messages/count_tokens` | Exact with Anthropic, a guess with others |
| `/v1/responses`, `/v1/embeddings` | Models of a provider that speaks OpenAI, if it has them |
| `/v1/models` | The models this key may use |

A translation loses a little.

- `temperature` and `top_p` do not reach a model that speaks only Anthropic, newer Claude models refuse them. Neither do `seed` and the penalties.
- The thoughts of a model are left out.
- Tools that run at the provider, such as its web search, work only without a translation. So do sound and documents.
- Without `max_tokens` an answer from Claude has at most 8192 tokens.

Prices in dollars, a cache for answers and sending a conversation to the same GPU again are not there (yet).

## All of it in the config

For servers that are set up by a script, everything can be in the Nginrfile too. What is there comes before what a command added.

```nginr
ai.example.com {
	ai {
		key web sha256:0c3a1f0e5f7b9d2846a1c3e5f7092b4d6f8a0c2e4f6071829a3b4c5d6e7f8091 {
			models smart local
			limit 1M/day 60r/m
		}
		model smart anthropic/claude-opus-5-6 openai/gpt-4o
		model local gpu/qwen3
		provider gpu http://10.0.0.5:8000 http://10.0.0.6:8000
	}
}
```

`nginr ai key web --offline` prints a key and its line for the config. The known providers take their key from the environment variable in the table, and only for their usual address.

| Option of `ai` | Default | |
|---|---|---|
| `key <name> <hash> [<limit>…]` | | A key for an app |
| `model <name> <provider>/<model>…` | | A name for models. `claude-*` with `anthropic/claude-*` takes all that fit |
| `provider <name> [<known one>] [<url>…]` | | Takes `key {$NAME}`, `key_file <path>` and `format openai anthropic` in braces |
| `public` | off | Everybody may use it without a key |
| `timeout` | `2m`, without a stream `10m` | How long to wait for an answer to begin. A provider that says it is still busy gets up to five times as long |
| `max_body` | `32MB` | The largest request |

[Metrics](features.md) has the requests, tokens and failures by key and model.
