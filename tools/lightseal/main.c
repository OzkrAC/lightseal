/*
 * lightseal, the tool: keys in files, and files sealed and opened.
 *
 *   lightseal keygen [-o KEYFILE]
 *   lightseal public [-i KEYFILE] [-o FILE]
 *   lightseal shared [-o FILE]
 *   lightseal fingerprint [FILE]
 *   lightseal seal [-r PUBLICFILE]... [-k SHAREDFILE] [-o FILE] [INPUT]
 *   lightseal open [-i KEYFILE] [-k SHAREDFILE] [-o FILE] [INPUT]
 *   lightseal version
 *   lightseal help
 *
 * It is a program on the library's public header and nothing else of the
 * library, so it is also the longest example of how the library is used.
 * What it asks of the system is in sys.h.
 *
 * Keys are in text files, one key in each, as hex after a label that
 * says which kind it is (docs/format.md, Key files). A sealed message is
 * the library's, byte for byte.
 *
 * A message is sealed and opened 64 KiB at a time, so the memory the
 * tool uses does not grow with the message. It grows with the number of
 * recipients: a header is some 23 KiB for each.
 *
 * What opening gives out: each chunk is written when it has passed its
 * check, so what has been written is always a true start of the message,
 * and only the exit status says that it is all of it. With -o FILE, a
 * message that turns out cut short or changed leaves no file. Into a
 * pipe, the bytes before the damage have gone out by then: whatever
 * reads them must not act on them before lightseal has exited with 0.
 *
 * The exit status is 0 when the command did what it was asked, 1 when it
 * could not (a file that cannot be read, a message that does not open),
 * and 2 when the command line is not one.
 *
 * Every secret the tool holds is in the static buffers below, and is
 * wiped before the tool exits by any way but a signal.
 */

#include <lightseal/lightseal.h>

#include "sys.h"

#define EXIT_DONE 0
#define EXIT_FAILED 1
#define EXIT_USAGE 2

/*
 * The longest header the tool writes or reads. A header's length is in
 * its first bytes, which nothing has checked when the tool must read all
 * of it, so a file from a stranger could ask for any amount of memory.
 * 64 MiB is the header of 2873 recipients.
 */
#define HEADER_LIMIT ((size_t)64 << 20)
#define RECIPIENT_LIMIT ((HEADER_LIMIT - LSL_HEADER_BYTES(0)) / LSL_STANZA_BYTES)

/* The most bytes of a key file. A public key's is some 47 KiB. */
#define KEY_FILE_LIMIT ((size_t)128 << 10)

/* The longest path that keygen adds ".pub" to. */
#define PATH_LIMIT 4096

#define SEALED_CHUNK_BYTES (LSL_CHUNK_BYTES + LSL_CHUNK_OVERHEAD)

/* --- What the tool holds --- */

static uint8_t secret_key[LSL_SECRET_KEY_BYTES];
static uint8_t shared_key[LSL_SHARED_KEY_BYTES];
static uint8_t public_key[LSL_PUBLIC_KEY_BYTES];
static uint8_t fingerprint[LSL_FINGERPRINT_BYTES];
static lsl_keypair pair;
static lsl_stream stream;

/* A key file as text, read or about to be written. */
static char file_text[KEY_FILE_LIMIT + 1];

/* Two chunks: the one being sealed or opened, and the one after it, read
 * ahead to know whether the first is the last. */
static uint8_t chunks[2][SEALED_CHUNK_BYTES];

static char message_text[2 * PATH_LIMIT];
static char public_path[PATH_LIMIT + 8];

/* Wipe all of the above that can hold a secret or a part of a message. */
static void wipe_everything(void) {
    lsl_bytes_wipe(secret_key, sizeof secret_key);
    lsl_bytes_wipe(shared_key, sizeof shared_key);
    lsl_keypair_wipe(&pair);
    lsl_stream_wipe(&stream);
    lsl_bytes_wipe(file_text, sizeof file_text);
    lsl_bytes_wipe(chunks, sizeof chunks);
}

/* --- Text --- */

static size_t text_length(const char *text) {
    size_t length = 0;
    while (text[length] != '\0') {
        length++;
    }
    return length;
}

static bool text_equal(const char *a, const char *b) {
    size_t i = 0;
    while (a[i] != '\0' && a[i] == b[i]) {
        i++;
    }
    return a[i] == b[i];
}

/* Text being put together in a buffer. What does not fit is left out,
 * and `full` says that something was. */
typedef struct {
    char  *text;
    size_t length;
    size_t capacity;
    bool   full;
} builder;

static void put_character(builder *to, char character) {
    if (to->length < to->capacity) {
        to->text[to->length++] = character;
    } else {
        to->full = true;
    }
}

static void put(builder *to, const char *text) {
    while (*text != '\0') {
        put_character(to, *text++);
    }
}

/*
 * The hex digit of a number from 0 to 15, and the number of a hex digit,
 * which is 16 for any other character. Neither has a branch or a table:
 * the digits of secret keys go through both, and the time they take
 * should say nothing of them. (Nothing checks that for the tool as
 * tests/ct_check.c does for the library. What the tool does with a key
 * it has read is the library's work.)
 */
static char hex_digit(uint32_t value) {
    const uint32_t letter = (9u - value) >> 31; /* 1 from 10 on */
    return (char)('0' + value + ((0u - letter) & (uint32_t)('a' - '0' - 10)));
}

static uint32_t hex_value(uint8_t character) {
    const uint32_t c = character;
    const uint32_t lower = c | 0x20u;
    const uint32_t is_digit = 1u ^ (((c - '0') | ('9' - c)) >> 31);
    const uint32_t is_letter = 1u ^ (((lower - 'a') | ('f' - lower)) >> 31);
    return ((0u - is_digit) & (c - '0')) | ((0u - is_letter) & (lower - 'a' + 10u)) |
           ((1u ^ (is_digit | is_letter)) << 4);
}

/* Bytes as hex, with a new line after every `wrap` bytes when wrap is
 * above 0, and after the last. */
static void put_hex(builder *to, const uint8_t *bytes, size_t count, size_t wrap) {
    for (size_t i = 0; i < count; i++) {
        put_character(to, hex_digit(bytes[i] >> 4));
        put_character(to, hex_digit(bytes[i] & 15u));
        if (wrap != 0 && ((i + 1) % wrap == 0 || i + 1 == count)) {
            put_character(to, '\n');
        }
    }
}

/* A fingerprint as people read it to each other: 16 groups of 4 hex
 * digits. The first 8 groups are its first 16 bytes. */
static void put_fingerprint(builder *to, const uint8_t bytes[LSL_FINGERPRINT_BYTES]) {
    for (size_t i = 0; i < LSL_FINGERPRINT_BYTES; i++) {
        if (i != 0 && i % 2 == 0) {
            put_character(to, ' ');
        }
        put_character(to, hex_digit(bytes[i] >> 4));
        put_character(to, hex_digit(bytes[i] & 15u));
    }
}

/* A number in decimal, in a buffer of 21 characters. */
static const char *decimal(uint64_t value, char text[21]) {
    char *at = text + 20;
    *at = '\0';
    do {
        *--at = (char)('0' + value % 10);
        value /= 10;
    } while (value != 0);
    return at;
}

/* --- Messages --- */

/* One line on the messages file: "lightseal: " and the parts. */
static void say_parts(const char *const parts[], size_t count) {
    builder line = { message_text, 0, sizeof message_text - 1, false };
    put(&line, "lightseal: ");
    for (size_t i = 0; i < count; i++) {
        put(&line, parts[i]);
    }
    line.text[line.length++] = '\n';
    (void)sys_write(SYS_MESSAGES, line.text, line.length);
}

#define say(...)                                         \
    say_parts((const char *const[]){ __VA_ARGS__ },      \
              sizeof((const char *const[]){ __VA_ARGS__ }) / sizeof(const char *))

static const char usage_text[] =
    "lightseal " LSL_VERSION_STRING ": files sealed to public keys, with shared keys, or both\n"
    "\n"
    "  lightseal keygen [-o KEYFILE]\n"
    "      Make a secret key. With -o, write it to KEYFILE and its public key\n"
    "      to KEYFILE.pub; without, write the secret key to standard output.\n"
    "  lightseal public [-i KEYFILE] [-o FILE]\n"
    "      Write the public key of a secret key.\n"
    "  lightseal shared [-o FILE]\n"
    "      Make a shared key: one that both sides hold before any message.\n"
    "  lightseal fingerprint [FILE]\n"
    "      Print the fingerprint of a public key, or of a secret key's public\n"
    "      key, to compare with its owner by another way than the key came.\n"
    "  lightseal seal [-r PUBLICFILE]... [-k SHAREDFILE] [-o FILE] [INPUT]\n"
    "      Seal INPUT so that the holder of any -r key's secret key opens it.\n"
    "      With -k, the opener needs the shared key as well; with -k and no\n"
    "      -r, the shared key alone.\n"
    "  lightseal open [-i KEYFILE] [-k SHAREDFILE] [-o FILE] [INPUT]\n"
    "      Open a sealed INPUT with a secret key, a shared key, or both, as it\n"
    "      was sealed.\n"
    "  lightseal version\n"
    "  lightseal help\n"
    "\n"
    "Without a file name, or with - for one, a command reads standard input\n"
    "and writes standard output. -o makes a new file, and refuses when there\n"
    "is one of that name already.\n"
    "\n"
    "open writes each part of a message when it has checked it. If the\n"
    "message turns out cut short or changed, open exits with status 1, and\n"
    "removes the file that -o made; what went to standard output before that\n"
    "is the true start of the message, and not all of it.\n"
    "\n"
    "Exit status: 0 done, 1 could not, 2 not a command line.\n";

/* --- Files --- */

static bool is_standard(const char *path) {
    return path == nullptr || text_equal(path, "-");
}

static const char *input_name(const char *path) {
    return is_standard(path) ? "standard input" : path;
}

/* Open what a command reads: its number, or -1 after saying why not. */
static int input_start(const char *path) {
    if (is_standard(path)) {
        return SYS_INPUT;
    }
    const int file = sys_open(path);
    if (file < 0) {
        say("cannot read ", path, ": ", sys_error(file));
        return -1;
    }
    return file;
}

static void input_finish(int file) {
    if (file > SYS_INPUT) {
        (void)sys_close(file);
    }
}

/* What a command writes: standard output, or a new file that is removed
 * again if it does not get all it was meant to hold. */
typedef struct {
    int         file;
    const char *path; /* nullptr for standard output */
    bool        written;
} output;

static const char *output_name(const output *out) {
    return out->path == nullptr ? "standard output" : out->path;
}

static bool output_start(output *out, const char *path, bool secret) {
    out->written = false;
    if (is_standard(path)) {
        out->file = SYS_OUTPUT;
        out->path = nullptr;
        return true;
    }
    out->path = path;
    out->file = sys_create(path, secret);
    if (out->file < 0) {
        say("cannot make ", path, ": ", sys_error(out->file));
        return false;
    }
    return true;
}

static bool output_put(output *out, const void *bytes, size_t count) {
    if (count == 0) {
        return true;
    }
    const int error = sys_write(out->file, bytes, count);
    if (error < 0) {
        say("cannot write ", output_name(out), ": ", sys_error(error));
        return false;
    }
    out->written = true;
    return true;
}

/* Give up an output that is not whole. */
static void output_abandon(output *out) {
    if (out->path != nullptr) {
        (void)sys_close(out->file);
        sys_remove(out->path);
    }
}

/* End an output that got everything. */
static bool output_finish(output *out) {
    if (out->path == nullptr) {
        return true;
    }
    const int error = sys_close(out->file);
    if (error < 0) {
        say("cannot write ", out->path, ": ", sys_error(error));
        sys_remove(out->path);
        return false;
    }
    return true;
}

/* A whole text to standard output or to a new file. */
static bool write_text(const char *path, bool secret, const char *text, size_t length) {
    output out;
    if (!output_start(&out, path, secret)) {
        return false;
    }
    if (!output_put(&out, text, length)) {
        output_abandon(&out);
        return false;
    }
    return output_finish(&out);
}

/* --- Key files (docs/format.md, Key files) --- */

typedef enum { KEY_SECRET, KEY_PUBLIC, KEY_SHARED, KEY_KINDS } key_kind;

static const struct {
    const char *label;
    size_t      bytes;
    const char *what;
} kinds[KEY_KINDS] = {
    [KEY_SECRET] = { "lightseal-secret-key-v1:", LSL_SECRET_KEY_BYTES, "a secret key" },
    [KEY_PUBLIC] = { "lightseal-public-key-v1:", LSL_PUBLIC_KEY_BYTES, "a public key" },
    [KEY_SHARED] = { "lightseal-shared-key-v1:", LSL_SHARED_KEY_BYTES, "a shared key" },
};

#define ACCEPT(kind) (1u << (kind))

static bool is_space(char character) {
    return character == ' ' || character == '\t' || character == '\r' || character == '\n';
}

static bool starts_with(const char *text, size_t length, const char *label) {
    size_t i = 0;
    while (label[i] != '\0') {
        if (i == length || text[i] != label[i]) {
            return false;
        }
        i++;
    }
    return true;
}

/*
 * Read the key in the text of a key file: lines that are empty or start
 * with # first, then a label, then the key's bytes in hex, with any
 * spaces and line ends between the digits, and nothing after.
 *
 * `accepted` says which kinds the caller takes. *found gets the kind and
 * bytes the key; bytes has room for the largest kind accepted. False,
 * after saying what is wrong with the file called name, when it does not
 * hold one such key; bytes is then wiped.
 */
static bool key_parse(const char *name, const char *text, size_t length, uint32_t accepted, key_kind *found,
                      uint8_t *bytes) {
    size_t at = 0;
    for (;;) {
        while (at < length && is_space(text[at])) {
            at++;
        }
        if (at == length || text[at] != '#') {
            break;
        }
        while (at < length && text[at] != '\n') {
            at++;
        }
    }

    uint32_t kind = 0;
    while (kind < KEY_KINDS && !starts_with(text + at, length - at, kinds[kind].label)) {
        kind++;
    }
    if (kind == KEY_KINDS) {
        say(name, " is not a lightseal key file");
        return false;
    }
    if ((accepted & ACCEPT(kind)) == 0) {
        const char *wanted = (accepted & ACCEPT(KEY_PUBLIC)) != 0   ? kinds[KEY_PUBLIC].what
                             : (accepted & ACCEPT(KEY_SECRET)) != 0 ? kinds[KEY_SECRET].what
                                                                    : kinds[KEY_SHARED].what;
        if (kind == KEY_SECRET && (accepted & ACCEPT(KEY_PUBLIC)) != 0) {
            say(name, " holds a secret key where a public key is needed: \"lightseal public\" writes its "
                      "public key, which is the one to give to others");
        } else {
            say(name, " holds ", kinds[kind].what, " where ", wanted, " is needed");
        }
        return false;
    }
    at += text_length(kinds[kind].label);

    const size_t count = kinds[kind].bytes;
    uint32_t other = 0;
    for (size_t i = 0; i < 2 * count; i++) {
        while (at < length && is_space(text[at])) {
            at++;
        }
        if (at == length) {
            lsl_bytes_wipe(bytes, count);
            say(name, " is cut short: it holds less than ", kinds[kind].what);
            return false;
        }
        const uint32_t value = hex_value((uint8_t)text[at++]);
        other |= value >> 4;
        bytes[i / 2] = (uint8_t)(i % 2 == 0 ? (value & 15u) << 4 : bytes[i / 2] | (value & 15u));
    }
    while (at < length && is_space(text[at])) {
        at++;
    }
    if (other != 0 || at != length) {
        lsl_bytes_wipe(bytes, count);
        say(name, " is damaged: ",
            other != 0 ? "its key has a character that is no hex digit" : "there is more after its key");
        return false;
    }
    *found = (key_kind)kind;
    return true;
}

/* Read the key file at path, or standard input, as key_parse does. */
static bool key_load(const char *path, uint32_t accepted, key_kind *found, uint8_t *bytes) {
    const char *name = input_name(path);
    const int file = input_start(path);
    if (file < 0) {
        return false;
    }
    const ptrdiff_t got = sys_read(file, file_text, sizeof file_text);
    input_finish(file);

    bool loaded = false;
    if (got < 0) {
        say("cannot read ", name, ": ", sys_error((int)got));
    } else if ((size_t)got > KEY_FILE_LIMIT) {
        say(name, " is too long to be a key file");
    } else {
        loaded = key_parse(name, file_text, (size_t)got, accepted, found, bytes);
    }
    lsl_bytes_wipe(file_text, sizeof file_text);
    return loaded;
}

/* The text of each kind of key file, in file_text: its length. */
static size_t secret_key_text(void) {
    builder text = { file_text, 0, KEY_FILE_LIMIT, false };
    put(&text, "# lightseal secret key. Keep it secret: whoever reads it opens every\n"
               "# message sealed to its public key. Its public key's fingerprint:\n# ");
    put_fingerprint(&text, fingerprint);
    put(&text, "\n");
    put(&text, kinds[KEY_SECRET].label);
    put_hex(&text, secret_key, sizeof secret_key, 0);
    put(&text, "\n");
    return text.length;
}

static size_t public_key_text(void) {
    builder text = { file_text, 0, KEY_FILE_LIMIT, false };
    put(&text, "# lightseal public key. Give it to those who seal messages to you, and\n"
               "# compare its fingerprint with them by another way than it came:\n# ");
    put_fingerprint(&text, fingerprint);
    put(&text, "\n");
    put(&text, kinds[KEY_PUBLIC].label);
    put(&text, "\n");
    put_hex(&text, public_key, sizeof public_key, 32);
    return text.length;
}

static size_t shared_key_text(void) {
    builder text = { file_text, 0, KEY_FILE_LIMIT, false };
    put(&text, "# lightseal shared key. Keep it secret, among those who seal and open\n"
               "# messages with it.\n");
    put(&text, kinds[KEY_SHARED].label);
    put_hex(&text, shared_key, sizeof shared_key, 0);
    put(&text, "\n");
    return text.length;
}

/* Make the key pair, the public key and the fingerprint of secret_key. */
static void expand_secret_key(void) {
    lsl_keypair_expand(&pair, secret_key);
    lsl_keypair_public_key(&pair, public_key);
    lsl_public_key_fingerprint(fingerprint, public_key);
}

/* --- The command line --- */

#define TAKES_IDENTITY 1u
#define TAKES_SHARED 2u
#define TAKES_OUTPUT 4u
#define TAKES_RECIPIENTS 8u
#define TAKES_INPUT 16u

typedef struct {
    const char *identity; /* -i */
    const char *shared;   /* -k */
    const char *output;   /* -o */
    const char *input;    /* the argument that is no option */
    uint32_t    recipient_count;
} options;

/* The files that -r named, in order. */
static const char *recipient_paths[RECIPIENT_LIMIT];

static int not_a_command_line(void) {
    say("\"lightseal help\" shows the commands and their options");
    return EXIT_USAGE;
}

/* Read the arguments after the command's name into *o. `takes` says what
 * the command accepts. False after saying what is wrong. */
static bool options_parse(options *o, const char *command, uint32_t takes, int argc, char **argv) {
    *o = (options){};
    bool only_files = false;
    for (int i = 2; i < argc; i++) {
        const char *argument = argv[i];
        if (only_files || argument[0] != '-' || argument[1] == '\0') {
            if ((takes & TAKES_INPUT) == 0) {
                say(command, " takes no file name but with an option: ", argument);
                return false;
            }
            if (o->input != nullptr) {
                say(command, " takes one input, and got ", o->input, " and ", argument);
                return false;
            }
            o->input = argument;
            continue;
        }
        if (text_equal(argument, "--")) {
            only_files = true;
            continue;
        }
        const char **value = nullptr;
        uint32_t needs = 0;
        if (text_equal(argument, "-i")) {
            value = &o->identity;
            needs = TAKES_IDENTITY;
        } else if (text_equal(argument, "-k")) {
            value = &o->shared;
            needs = TAKES_SHARED;
        } else if (text_equal(argument, "-o")) {
            value = &o->output;
            needs = TAKES_OUTPUT;
        } else if (text_equal(argument, "-r")) {
            needs = TAKES_RECIPIENTS;
        }
        if (needs == 0 || (takes & needs) == 0) {
            say(command, " has no option ", argument);
            return false;
        }
        if (i + 1 == argc) {
            say(argument, " needs a file name after it");
            return false;
        }
        const char *path = argv[++i];
        if (value == nullptr) {
            if (o->recipient_count == RECIPIENT_LIMIT) {
                char number[21];
                say("more public keys than this tool seals to, which is ", decimal(RECIPIENT_LIMIT, number));
                return false;
            }
            recipient_paths[o->recipient_count++] = path;
        } else if (*value != nullptr) {
            say(argument, " was given twice");
            return false;
        } else {
            *value = path;
        }
    }
    return true;
}

/* Standard input holds one thing. False, after saying so, when the
 * command line asks for two or more of these from it. */
static bool one_from_standard_input(const char *a, bool a_is_read, const char *b, bool b_is_read, const char *c,
                                    bool c_is_read) {
    const uint32_t count = (uint32_t)(a_is_read && is_standard(a)) + (uint32_t)(b_is_read && is_standard(b)) +
                           (uint32_t)(c_is_read && is_standard(c));
    if (count > 1) {
        say("standard input can be one file, and the command line reads two from it");
        return false;
    }
    return true;
}

/* --- The commands --- */

static int command_keygen(const options *o) {
    const lsl_status status = lsl_secret_key_generate(secret_key);
    if (status != LSL_OK) {
        say("cannot make a key: ", lsl_status_text(status));
        return EXIT_FAILED;
    }
    expand_secret_key();

    if (is_standard(o->output)) {
        return write_text(nullptr, true, file_text, secret_key_text()) ? EXIT_DONE : EXIT_FAILED;
    }

    builder name = { public_path, 0, sizeof public_path - 1, false };
    put(&name, o->output);
    put(&name, ".pub");
    public_path[name.length] = '\0';
    if (name.full || text_length(o->output) > PATH_LIMIT) {
        say("the name of the key file is too long");
        return EXIT_FAILED;
    }

    /* Both files are made before either is written, so that a name that
     * is taken leaves no half of a pair behind. */
    output secret_file, public_file;
    if (!output_start(&secret_file, o->output, true)) {
        return EXIT_FAILED;
    }
    if (!output_start(&public_file, public_path, false)) {
        output_abandon(&secret_file);
        return EXIT_FAILED;
    }
    bool written = output_put(&secret_file, file_text, secret_key_text());
    written = written && output_put(&public_file, file_text, public_key_text());
    if (!written) {
        output_abandon(&secret_file);
        output_abandon(&public_file);
        return EXIT_FAILED;
    }
    /* A file that does not close well is removed, and then its pair is
     * of no use either. */
    if (!output_finish(&secret_file)) {
        output_abandon(&public_file);
        return EXIT_FAILED;
    }
    if (!output_finish(&public_file)) {
        sys_remove(o->output);
        return EXIT_FAILED;
    }

    char text[80];
    builder shown = { text, 0, sizeof text - 1, false };
    put_fingerprint(&shown, fingerprint);
    text[shown.length] = '\0';
    say("the secret key is in ", o->output, " and its public key in ", public_path);
    say("fingerprint: ", text);
    return EXIT_DONE;
}

static int command_public(const options *o) {
    key_kind kind;
    if (!key_load(o->identity, ACCEPT(KEY_SECRET), &kind, secret_key)) {
        return EXIT_FAILED;
    }
    expand_secret_key();
    return write_text(o->output, false, file_text, public_key_text()) ? EXIT_DONE : EXIT_FAILED;
}

static int command_shared(const options *o) {
    const lsl_status status = lsl_shared_key_generate(shared_key);
    if (status != LSL_OK) {
        say("cannot make a key: ", lsl_status_text(status));
        return EXIT_FAILED;
    }
    return write_text(o->output, true, file_text, shared_key_text()) ? EXIT_DONE : EXIT_FAILED;
}

static int command_fingerprint(const options *o) {
    /* A public key is the larger of the two, and is read into its place. */
    key_kind kind;
    if (!key_load(o->input, ACCEPT(KEY_SECRET) | ACCEPT(KEY_PUBLIC), &kind, public_key)) {
        return EXIT_FAILED;
    }
    if (kind == KEY_SECRET) {
        for (size_t i = 0; i < sizeof secret_key; i++) {
            secret_key[i] = public_key[i];
        }
        expand_secret_key();
    } else {
        const lsl_status status = lsl_public_key_check(public_key);
        if (status != LSL_OK) {
            say(input_name(o->input), ": ", lsl_status_text(status));
            return EXIT_FAILED;
        }
        lsl_public_key_fingerprint(fingerprint, public_key);
    }

    char text[81];
    builder shown = { text, 0, sizeof text - 1, false };
    put_fingerprint(&shown, fingerprint);
    put(&shown, "\n");
    return write_text(nullptr, false, text, shown.length) ? EXIT_DONE : EXIT_FAILED;
}

/* The chunks of what `in` holds, sealed, to `out`. */
static bool seal_chunks(int in, const char *in_name, output *out) {
    uint32_t current = 0;
    ptrdiff_t have = sys_read(in, chunks[current], LSL_CHUNK_BYTES);
    for (;;) {
        /* A chunk that came full may have more after it: read ahead. */
        ptrdiff_t ahead = 0;
        if (have == LSL_CHUNK_BYTES) {
            ahead = sys_read(in, chunks[current ^ 1], LSL_CHUNK_BYTES);
        }
        if (have < 0 || ahead < 0) {
            say("cannot read ", in_name, ": ", sys_error((int)(have < 0 ? have : ahead)));
            return false;
        }
        const bool last = ahead == 0;
        const lsl_status status = lsl_seal_chunk(&stream, chunks[current], chunks[current], (size_t)have, last);
        if (status != LSL_OK) {
            say("cannot seal: ", lsl_status_text(status));
            return false;
        }
        if (!output_put(out, chunks[current], (size_t)have + LSL_CHUNK_OVERHEAD)) {
            return false;
        }
        if (last) {
            return true;
        }
        current ^= 1;
        have = ahead;
    }
}

static int command_seal(const options *o) {
    const uint32_t count = o->recipient_count;
    if (count == 0 && o->shared == nullptr) {
        say("seal needs a public key to seal to (-r), a shared key (-k), or both");
        return not_a_command_line();
    }
    if (!one_from_standard_input(o->shared, o->shared != nullptr, o->input, true, nullptr, false)) {
        return not_a_command_line();
    }
    for (uint32_t i = 0; i < count; i++) {
        if (is_standard(recipient_paths[i])) {
            say("a public key is read from a file, not from standard input");
            return not_a_command_line();
        }
    }

    const size_t header_length = LSL_HEADER_BYTES(count);
    const size_t keys_length = (size_t)count * LSL_PUBLIC_KEY_BYTES;
    const size_t list_length = (size_t)count * sizeof(const uint8_t *);
    uint8_t *header = sys_memory(header_length);
    uint8_t *keys = count == 0 ? nullptr : sys_memory(keys_length);
    const uint8_t **list = count == 0 ? nullptr : sys_memory(list_length);
    int in = -1;
    int result = EXIT_FAILED;
    output out;

    if (header == nullptr || (count != 0 && (keys == nullptr || list == nullptr))) {
        say("not enough memory for the keys of ", count == 1 ? "the recipient" : "so many recipients");
        goto done;
    }
    for (uint32_t i = 0; i < count; i++) {
        uint8_t *key = keys + (size_t)i * LSL_PUBLIC_KEY_BYTES;
        key_kind kind;
        if (!key_load(recipient_paths[i], ACCEPT(KEY_PUBLIC), &kind, key)) {
            goto done;
        }
        const lsl_status status = lsl_public_key_check(key);
        if (status != LSL_OK) {
            say(recipient_paths[i], ": ", lsl_status_text(status));
            goto done;
        }
        list[i] = key;
    }
    if (o->shared != nullptr) {
        key_kind kind;
        if (!key_load(o->shared, ACCEPT(KEY_SHARED), &kind, shared_key)) {
            goto done;
        }
    }

    in = input_start(o->input);
    if (in < 0) {
        goto done;
    }
    if (is_standard(o->output) && sys_is_terminal(SYS_OUTPUT)) {
        say("a sealed message is not text, and standard output is a terminal: name a file with -o, or "
            "redirect");
        goto done;
    }
    if (!output_start(&out, o->output, false)) {
        goto done;
    }
    const lsl_status status =
        lsl_seal_start(&stream, header, header_length, list, count, o->shared != nullptr ? shared_key : nullptr);
    if (status != LSL_OK) {
        say("cannot seal: ", lsl_status_text(status));
        output_abandon(&out);
        goto done;
    }
    if (!output_put(&out, header, header_length) || !seal_chunks(in, input_name(o->input), &out)) {
        output_abandon(&out);
        goto done;
    }
    if (output_finish(&out)) {
        result = EXIT_DONE;
    }

done:
    if (in >= 0) {
        input_finish(in);
    }
    if (header != nullptr) {
        sys_memory_free(header, header_length);
    }
    if (keys != nullptr) {
        sys_memory_free(keys, keys_length);
    }
    if (list != nullptr) {
        sys_memory_free(list, list_length);
    }
    return result;
}

/* The chunks that follow a header in `in`, opened, to `out`. */
static bool open_chunks(int in, const char *in_name, output *out) {
    uint32_t current = 0;
    ptrdiff_t have = sys_read(in, chunks[current], SEALED_CHUNK_BYTES);
    for (;;) {
        ptrdiff_t ahead = 0;
        if (have == SEALED_CHUNK_BYTES) {
            ahead = sys_read(in, chunks[current ^ 1], SEALED_CHUNK_BYTES);
        }
        if (have < 0 || ahead < 0) {
            say("cannot read ", in_name, ": ", sys_error((int)(have < 0 ? have : ahead)));
            return false;
        }
        const bool last = ahead == 0;
        const lsl_status status = lsl_open_chunk(&stream, chunks[current], chunks[current], (size_t)have, last);
        if (status != LSL_OK) {
            say(in_name, " does not open: it was cut short or changed after it was sealed");
            if (out->path == nullptr && out->written) {
                say("what was written before this is the start of the message, and not all of it");
            }
            return false;
        }
        if (!output_put(out, chunks[current], (size_t)have - LSL_CHUNK_OVERHEAD)) {
            return false;
        }
        if (last) {
            return true;
        }
        current ^= 1;
        have = ahead;
    }
}

static int command_open(const options *o) {
    if (o->identity == nullptr && o->shared == nullptr) {
        say("open needs the secret key (-i), the shared key (-k), or both, as the message was sealed");
        return not_a_command_line();
    }
    if (!one_from_standard_input(o->identity, o->identity != nullptr, o->shared, o->shared != nullptr, o->input,
                                 true)) {
        return not_a_command_line();
    }
    const char *name = input_name(o->input);
    key_kind kind;
    if (o->identity != nullptr) {
        if (!key_load(o->identity, ACCEPT(KEY_SECRET), &kind, secret_key)) {
            return EXIT_FAILED;
        }
        lsl_keypair_expand(&pair, secret_key);
    }
    if (o->shared != nullptr && !key_load(o->shared, ACCEPT(KEY_SHARED), &kind, shared_key)) {
        return EXIT_FAILED;
    }

    uint8_t prelude[LSL_PRELUDE_BYTES];
    uint8_t *header = nullptr;
    size_t header_length = 0;
    int result = EXIT_FAILED;
    output out;
    char number[21], limit[21];

    const int in = input_start(o->input);
    if (in < 0) {
        return EXIT_FAILED;
    }
    ptrdiff_t got = sys_read(in, prelude, sizeof prelude);
    if (got < 0) {
        say("cannot read ", name, ": ", sys_error((int)got));
        goto done;
    }
    if ((size_t)got < sizeof prelude || lsl_header_length(prelude, &header_length) != LSL_OK) {
        header_length = 0;
        say(name, " is not a sealed message that this version of lightseal reads");
        goto done;
    }
    if (header_length > HEADER_LIMIT) {
        say(name, " says its header is ", decimal(header_length, number), " bytes long, and this tool reads none above ",
            decimal(HEADER_LIMIT, limit));
        header_length = 0;
        goto done;
    }
    header = sys_memory(header_length);
    if (header == nullptr) {
        say("not enough memory for the header of ", name);
        goto done;
    }
    for (size_t i = 0; i < sizeof prelude; i++) {
        header[i] = prelude[i];
    }
    got = sys_read(in, header + sizeof prelude, header_length - sizeof prelude);
    if (got < 0) {
        say("cannot read ", name, ": ", sys_error((int)got));
        goto done;
    }
    if ((size_t)got < header_length - sizeof prelude) {
        say(name, " is cut short: it ends within its header");
        goto done;
    }

    const lsl_status status = lsl_open_start(&stream, header, header_length, o->identity != nullptr ? &pair : nullptr,
                                             o->shared != nullptr ? shared_key : nullptr);
    switch (status) {
    case LSL_OK:
        break;
    case LSL_ERROR_SHARED_KEY:
        say(name, o->shared != nullptr ? " was sealed with no shared key: open it without -k"
                                       : " was sealed with a shared key: give it with -k");
        goto done;
    case LSL_ERROR_NOT_RECIPIENT:
        say(name, o->identity != nullptr ? " was not sealed to this secret key"
                                         : " was sealed to public keys: give your secret key with -i");
        goto done;
    case LSL_ERROR_AUTHENTICATION:
        say(name, o->shared != nullptr
                      ? " does not open: it was changed after it was sealed, or this is not the shared key it was "
                        "sealed with"
                      : " does not open: it was changed after it was sealed");
        goto done;
    default:
        say(name, ": ", lsl_status_text(status));
        goto done;
    }

    /* The file is made only now, when the keys have opened the header:
     * the wrong key leaves nothing behind. Only its owner reads it. */
    if (!output_start(&out, o->output, true)) {
        goto done;
    }
    if (!open_chunks(in, name, &out)) {
        output_abandon(&out);
        goto done;
    }
    if (output_finish(&out)) {
        result = EXIT_DONE;
    }

done:
    input_finish(in);
    if (header != nullptr) {
        sys_memory_free(header, header_length);
    }
    return result;
}

static int run(int argc, char **argv) {
    static const struct {
        const char *name;
        uint32_t    takes;
        int (*run)(const options *o);
    } commands[] = {
        { "keygen", TAKES_OUTPUT, command_keygen },
        { "public", TAKES_IDENTITY | TAKES_OUTPUT, command_public },
        { "shared", TAKES_OUTPUT, command_shared },
        { "fingerprint", TAKES_INPUT, command_fingerprint },
        { "seal", TAKES_RECIPIENTS | TAKES_SHARED | TAKES_OUTPUT | TAKES_INPUT, command_seal },
        { "open", TAKES_IDENTITY | TAKES_SHARED | TAKES_OUTPUT | TAKES_INPUT, command_open },
    };

    if (argc < 2) {
        say("no command");
        return not_a_command_line();
    }
    const char *command = argv[1];
    if (text_equal(command, "help") || text_equal(command, "--help") || text_equal(command, "-h")) {
        return sys_write(SYS_OUTPUT, usage_text, sizeof usage_text - 1) == 0 ? EXIT_DONE : EXIT_FAILED;
    }
    if (text_equal(command, "version") || text_equal(command, "--version")) {
        static const char version[] = "lightseal " LSL_VERSION_STRING "\n";
        return sys_write(SYS_OUTPUT, version, sizeof version - 1) == 0 ? EXIT_DONE : EXIT_FAILED;
    }
    for (size_t i = 0; i < sizeof commands / sizeof commands[0]; i++) {
        if (text_equal(command, commands[i].name)) {
            options o;
            if (!options_parse(&o, command, commands[i].takes, argc, argv)) {
                return not_a_command_line();
            }
            return commands[i].run(&o);
        }
    }
    say("no command ", command);
    return not_a_command_line();
}

int main(int argc, char **argv) {
    const int status = run(argc, argv);
    wipe_everything();
    return status;
}
