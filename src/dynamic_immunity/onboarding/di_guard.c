/* Server-local guard for one dedicated Redis/Valkey application account.
 * Compile with the matching vendor's redismodule.h and a reviewed policy.h.
 * The account must have only the generated module ACL, never raw data commands. */
#include "redismodule.h"
#include <stdint.h>
#include <string.h>

enum { GET = 1, MGET = 2, SET = 4, DEL = 8 };
typedef struct { const char *prefix; size_t length; unsigned grants; } Scope;
typedef struct { const char *data; size_t length; } Marker;
#include "policy.h"

static RedisModuleCtx *lookup;
static unsigned long long (*client_id)(RedisModuleCommandFilterCtx *);
static long long accepted, rejected, withheld;
static long long ticks[11];
static unsigned units[11];

static int same_user(RedisModuleString *value) {
    if (!value) return 0;
    size_t length;
    const char *bytes = RedisModule_StringPtrLen(value, &length);
    return length == sizeof(account)-1 && !memcmp(bytes, account, length);
}

/* Only the protected principal gets transparent routing. The ACL still denies
 * raw commands if the optional routing API is missing or the module is absent. */
static void route(RedisModuleCommandFilterCtx *filter) {
    if (!RedisModule_CommandFilterArgsCount(filter)) return;
    size_t n;
    const char *arg = RedisModule_StringPtrLen(RedisModule_CommandFilterArgGet(filter, 0), &n);
    if (n != 3 && n != 4) return;
    char name[8] = "di.";
    for (size_t i = 0; i < n; ++i)
        name[3+i] = (arg[i] >= 'A' && arg[i] <= 'Z') ? arg[i]+32 : arg[i];
    if (n == 3 && memcmp(name+3,"get",3) && memcmp(name+3,"set",3) && memcmp(name+3,"del",3)) return;
    if (n == 4 && memcmp(name+3,"mget",4)) return;
    uint64_t id = client_id(filter);
    if (!id) return;
    RedisModuleString *user = RedisModule_GetClientUserNameById(lookup, id);
    if (!user) return;
    int match = same_user(user);
    RedisModule_FreeString(lookup, user);
    if (match) {
        RedisModuleString *replacement = RedisModule_CreateString(NULL, name, n+3);
        if (RedisModule_CommandFilterArgReplace(filter, 0, replacement) != REDISMODULE_OK)
            RedisModule_FreeString(NULL, replacement);
    }
}

static int matches(const char *bytes, size_t length, const Marker *markers) {
    for (const Marker *m = markers; m->length; ++m) {
        if (m->length > length) continue;
        /* Bound work for repetitive binary values and long overlapping patterns. */
        if (m->length > 128) return 1;
        size_t border[128] = {0};
        for (size_t i = 1, j = 0; i < m->length; ++i) {
            while (j && m->data[i] != m->data[j]) j = border[j-1];
            if (m->data[i] == m->data[j]) ++j;
            border[i] = j;
        }
        for (size_t i = 0, j = 0; i < length; ++i) {
            while (j && bytes[i] != m->data[j]) j = border[j-1];
            if (bytes[i] == m->data[j]) ++j;
            if (j == m->length) return 1;
        }
    }
    return 0;
}

static int unsafe_reply(const char *bytes, size_t length) {
    return !bytes || length > MAX_REPLY || matches(bytes, length, response_markers);
}

static int deny(RedisModuleCtx *ctx, int output) {
    if (output) ++withheld; else ++rejected;
    return RedisModule_ReplyWithError(ctx, "DENIED reviewed cache policy");
}

static int within_rate(unsigned count) {
    long long now = RedisModule_Milliseconds()/100;
    unsigned bucket = (unsigned)(now % 11);
    if (ticks[bucket] != now) {
        ticks[bucket] = now;
        units[bucket] = 0;
    }
    if (units[bucket] <= READ_LIMIT) units[bucket] += count;
    unsigned total = 0;
    for (unsigned i = 0; i < 11; ++i)
        if (ticks[i] >= now-10) total += units[i];
    return total <= READ_LIMIT;
}

static int operation(RedisModuleCtx *ctx, RedisModuleString **argv, int argc, unsigned op) {
    RedisModule_AutoMemory(ctx);
    if (!same_user(RedisModule_GetCurrentUserName(ctx)) ||
        (RedisModule_GetContextFlags(ctx) & (REDISMODULE_CTX_FLAGS_LUA | REDISMODULE_CTX_FLAGS_MULTI |
                                             REDISMODULE_CTX_FLAGS_REPLICATED))) return deny(ctx, 0);
    if (argc < 2 || (op != MGET && argc != (op == SET ? 3 : 2))) return deny(ctx, 0);
    int keys = op == MGET ? argc-1 : 1;
    if (keys > MAX_BATCH || keys > 1024) return deny(ctx, 0);
    const Scope *chosen = NULL;
    size_t total = 0;
    for (int i = 1; i < argc; ++i) {
        size_t n;
        const char *data = RedisModule_StringPtrLen(argv[i], &n);
        if (n > MAX_REQUEST-total || matches(data, n, request_markers)) return deny(ctx, 0);
        total += n;
        if (i > keys) continue;
        const Scope *scope = scopes;
        while (scope->length && (n < scope->length || memcmp(data, scope->prefix, scope->length))) ++scope;
        if (!(scope->grants & op) || (chosen && chosen != scope)) return deny(ctx, 0);
        chosen = scope;
    }
    RedisModuleCallReply *reply;
    if (op == GET || op == MGET) {
        if (keys > MAX_ITEMS || !within_rate((unsigned)keys)) return deny(ctx, 0);
        /* Bound the native call's allocation before materializing the reply. */
        total = 0;
        for (int i = 1; i <= keys; ++i) {
            RedisModuleKey *key = RedisModule_OpenKey(ctx, argv[i], REDISMODULE_READ);
            if (key) {
                if (RedisModule_KeyType(key) == REDISMODULE_KEYTYPE_STRING) {
                    size_t length = RedisModule_ValueLength(key);
                    if (length > MAX_REPLY-total) return deny(ctx, 1);
                    total += length;
                }
                RedisModule_CloseKey(key);
            }
        }
        reply = RedisModule_Call(ctx, op == GET ? "GET" : "MGET", "v", argv+1, (size_t)keys);
        if (!reply) return deny(ctx, 1);
        size_t length = 0;
        const char *data = RedisModule_CallReplyProto(reply, &length);
        if (unsafe_reply(data, length)) return deny(ctx, 1);
    } else {
        /* Check every successful response before the only possible mutation.
         * Replicate the native change. Never expose arbitrary server errors. */
        if (op == SET) {
            if (unsafe_reply("+OK\r\n", 5)) return deny(ctx, 0);
            reply = RedisModule_Call(ctx, "SET", "!ss", argv[1], argv[2]);
        } else {
            if (unsafe_reply(":0\r\n", 4) || unsafe_reply(":1\r\n", 4)) return deny(ctx, 0);
            reply = RedisModule_Call(ctx, "DEL", "!s", argv[1]);
        }
    }
    if (!reply || RedisModule_CallReplyType(reply) == REDISMODULE_REPLY_ERROR) return deny(ctx, 0);
    ++accepted;
    return RedisModule_ReplyWithCallReply(ctx, reply);
}

#define HANDLER(method, kind) \
    static int method(RedisModuleCtx *ctx, RedisModuleString **argv, int argc) { \
        return operation(ctx, argv, argc, kind); \
    }
HANDLER(read_one, GET)
HANDLER(read_many, MGET)
HANDLER(write_one, SET)
HANDLER(remove_one, DEL)

static int stats(RedisModuleCtx *ctx, RedisModuleString **argv, int argc) {
    (void)argv;
    if (argc != 1) return RedisModule_WrongArity(ctx);
    RedisModule_ReplyWithArray(ctx, 4);
    RedisModule_ReplyWithLongLong(ctx, lookup != NULL);
    RedisModule_ReplyWithLongLong(ctx, accepted);
    RedisModule_ReplyWithLongLong(ctx, rejected);
    RedisModule_ReplyWithLongLong(ctx, withheld);
    return REDISMODULE_OK;
}

int RedisModule_OnLoad(RedisModuleCtx *ctx, RedisModuleString **argv, int argc) {
    (void)argv;
    if (argc || RedisModule_Init(ctx, "di_guard", 1, REDISMODULE_APIVER_1) == REDISMODULE_ERR)
        return REDISMODULE_ERR;
    if (!RedisModule_GetCurrentUserName || !RedisModule_GetClientUserNameById ||
        !RedisModule_GetDetachedThreadSafeContext) return REDISMODULE_ERR;
    if (RedisModule_CreateCommand(ctx, "di.get", read_one, "readonly", 1, 1, 1) ||
        RedisModule_CreateCommand(ctx, "di.mget", read_many, "readonly", 1, -1, 1) ||
        RedisModule_CreateCommand(ctx, "di.set", write_one, "write deny-oom", 1, 1, 1) ||
        RedisModule_CreateCommand(ctx, "di.del", remove_one, "write", 1, 1, 1) ||
        RedisModule_CreateCommand(ctx, "di.stats", stats, "readonly", 0, 0, 0)) return REDISMODULE_ERR;
    /* The filter client ID API is optional on older servers. In that case
     * clients must use DI.GET etc. and the native ACL still denies raw GET. */
    if (RedisModule_GetApi("RedisModule_CommandFilterGetClientId", (void **)&client_id) != REDISMODULE_OK)
        RedisModule_GetApi("ValkeyModule_CommandFilterGetClientId", (void **)&client_id);
    if (client_id) {
        lookup = RedisModule_GetDetachedThreadSafeContext(ctx);
        if (!lookup) return REDISMODULE_ERR;
        if (!RedisModule_RegisterCommandFilter(ctx, route, REDISMODULE_CMDFILTER_NOSELF)) {
            RedisModule_FreeThreadSafeContext(lookup);
            lookup = NULL;
            return REDISMODULE_ERR;
        }
    }
    return REDISMODULE_OK;
}

int RedisModule_OnUnload(RedisModuleCtx *ctx) {
    (void)ctx;
    if (lookup) RedisModule_FreeThreadSafeContext(lookup);
    return REDISMODULE_OK;
}
