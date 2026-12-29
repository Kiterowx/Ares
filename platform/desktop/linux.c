#define _GNU_SOURCE
#include "desktop.h"
#include <gtk/gtk.h>
#include <gdk/gdkkeysyms.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

extern int32_t ares_image_ok(void);

typedef struct {
    GtkWidget *window, *nav[PAGES], *language, *header, *body, *title, *subtitle, *format;
    GtkWidget *row[FIELDS], *label[FIELDS], *entry[FIELDS], *choose[3], *combo;
    GtkWidget *notes, *block[4], *heading[4], *text[4], *bottom, *primary, *verify, *convert;
    GtkWidget *message, *status, *value, *copy, *progress, *classic, *key_detail, *key_box;
    GdkPixbuf *icons[15];
    int page;
    char *saved[2][FIELDS];
    char *import_reference, *import_output;
    char verified_patch[65], verified_base[65];
    struct stat selected[3];
    bool updating, raw, closing, retry;
    Worker job;
} Desktop;
static Desktop ui;
static const Message pages[PAGES] = {MSG_Apply, MSG_Create, MSG_Identity, MSG_Help};
static const Message titles[PAGES] = {MSG_ApplyPatch, MSG_CreatePatch, MSG_MyIdentity, MSG_Help};

bool platform_engine(char *out, size_t cap) {
    ssize_t n = readlink("/proc/self/exe", out, cap);
    if (n <= 0 || (size_t)n >= cap) return false;
    out[n] = 0;
    char *leaf = strrchr(out, '/');
    if (!leaf || (size_t)(leaf + 1 - out) + sizeof "ares" > cap) return false;
    memcpy(leaf + 1, "ares", sizeof "ares");
    return true;
}

bool platform_hash(int fd, unsigned char sha[32]) {
    unsigned char block[65536];
    GChecksum *sum = g_checksum_new(G_CHECKSUM_SHA256);
    if (!sum) return false;
    ssize_t n;
    while ((n = read(fd, block, sizeof block)) > 0) g_checksum_update(sum, block, n);
    gsize count = 32;
    g_checksum_get_digest(sum, sha, &count);
    g_checksum_free(sum);
    return !n && count == 32;
}

static const char skin[] =
    "#ares {background:#faf7f2;color:#301c20;font-family:'Inter','Noto Sans','DejaVu Sans',sans-serif;font-size:14px;}"
    "#ares label {color:inherit;}"
    "#ares #header {background:#201517;color:#f7ece1;padding:0 26px;}"
    "#ares button {background:#fff;color:#382329;border:1px solid #d7c8bb;border-radius:7px;"
    "  box-shadow:none;text-shadow:none;padding:6px 15px;min-height:27px;font-weight:600;}"
    "#ares button:hover {background:#f7ebe3;border-color:#c69e8c;}"
    "#ares button:active {background:#eedacf;}"
    "#ares button:disabled,#ares entry:disabled {opacity:0.57;}"
    "#ares #header button {background:transparent;border:0;border-radius:0;color:#f3e5d9;"
    "  border-bottom:3px solid transparent;min-height:60px;padding:7px 13px 4px;font-size:15px;}"
    "#ares #header button:hover {background:#341e22;color:#fff;}"
    "#ares #header button.selected {color:#fff;border-color:#f2ba53;}"
    "#ares #header combobox button {background:#362428;border-radius:6px;border:1px solid #594348;"
    "  font-size:13px;min-height:23px;padding:5px 10px;}"
    "#ares #header combobox {color:#fff6e8;}"
    "#ares #header combobox cellview, #ares #header combobox arrow {color:#fff6e8;}"
    "#ares #title {font-size:26px;font-weight:700;}"
    "#ares .note {color:#674f52;}"
    "#ares #caption {font-size:13px;}"
    "#ares .field {font-size:13px;font-weight:600;color:#493036;}"
    "#ares entry {color:#311f23;background:#fff;box-shadow:none;border:1px solid #d7c8bb;border-radius:7px;"
    "  min-height:39px;padding:0 13px;caret-color:#a31b31;}"
    "#ares entry:focus {border-color:#9c2337;box-shadow:0 0 0 2px alpha(#9c2337,0.12);}"
    "#ares entry selection,#ares label selection {background:#973047;color:#fff;}"
    "#ares button:focus {outline:2px solid #bf7210;outline-offset:-4px;}"
    "#ares #primary {background:#a9122b;border-color:#a9122b;color:white;min-width:147px;min-height:33px;}"
    "#ares #primary:hover {background:#900d24;}"
    "#ares #primary:active {background:#750b22;}"
    "#ares #value {font-family:'DejaVu Sans Mono',monospace;font-size:13px;color:#442d32;}"
    "#ares #ok {color:#186344;} #ares #warning {color:#934700;} #ares #error {color:#a10f29;}"
    "#ares #neutral {color:#665054;} #ares #badge {font-weight:600;color:#7a383f;}"
    "#ares #warningBadge {background:#faeacf;border:1px solid #f2d299;padding:5px 11px;"
    "  border-radius:14px;color:#843c00;font-size:13px;font-weight:600;}"
    "#ares #actions {border-top:1px solid #ded2c8;padding-top:17px;}"
    "#ares #noteTitle {font-size:16px;font-weight:600;color:#7b1e31;}"
    "#ares separator {background:#ded2c8;min-height:1px;}"
    "#ares progressbar trough {border:0;background:#e8dcd3;min-height:5px;}"
    "#ares progressbar progress {border:0;background:#a9122b;min-height:5px;}"
    "#ares #keyBox {border:1px solid #e3d6ca;border-radius:8px;padding:12px 15px;background:#fffcf7;}"
    "#ares entry image {margin-right:9px;}"
    "#ares checkbutton {color:#382329;}";

static GtkWidget *box(GtkOrientation o, int gap) { return gtk_box_new(o, gap); }
static GtkWidget *col(int gap) { return box(GTK_ORIENTATION_VERTICAL, gap); }
static GtkWidget *row(int gap) { return box(GTK_ORIENTATION_HORIZONTAL, gap); }
static void put(GtkWidget *box, GtkWidget *widget, gboolean wide) {
    gtk_box_pack_start(GTK_BOX(box), widget, wide, wide, 0);
}
static GtkWidget *label(const char *text, const char *name) {
    GtkWidget *item = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(item), 0);
    if (name) gtk_widget_set_name(item, name);
    return item;
}
static void class_add(GtkWidget *w, const char *s) {
    gtk_style_context_add_class(gtk_widget_get_style_context(w), s);
}
static void wrap(GtkWidget *item) {
    gtk_label_set_line_wrap(GTK_LABEL(item), TRUE);
    gtk_label_set_line_wrap_mode(GTK_LABEL(item), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_max_width_chars(GTK_LABEL(item), 44);
}
static void set(GtkWidget *w, Message key) { gtk_label_set_text(GTK_LABEL(w), tr(key)); }
static void button_text(GtkWidget *w, Message key) { gtk_button_set_label(GTK_BUTTON(w), tr(key)); }
static void margin(GtkWidget *view, int h, int v) {
    gtk_widget_set_margin_start(view,h); gtk_widget_set_margin_end(view,h);
    gtk_widget_set_margin_top(view,v); gtk_widget_set_margin_bottom(view,v);
}
static GtkWidget *button(GCallback callback, int index) {
    GtkWidget *w = gtk_button_new_with_label("");
    g_signal_connect(w,"clicked",callback,GINT_TO_POINTER(index));
    return w;
}

static const char *field(int k) { return gtk_entry_get_text(GTK_ENTRY(ui.entry[k])); }
static void fill(int k, const char *s) { gtk_entry_set_text(GTK_ENTRY(ui.entry[k]), s ? s : ""); }
static void status(Message key, const char *severity) {
    set(ui.status, key);
    gtk_widget_set_name(ui.status, severity);
    gtk_widget_set_visible(ui.status, key != MSG_Empty);
}
static void clear_result(void) {
    status(MSG_Empty, "neutral");
    gtk_label_set_text(GTK_LABEL(ui.value), "");
    gtk_widget_hide(ui.message);
}
static void result_status(Message key, const char *severity) {
    status(key,severity);
    if (ui.job.op == CREATE || ui.job.op == IMPORT || ui.job.op == EXPORT) {
        char *line = g_strdup_printf("%s   ·   %s",tr(key),tr(ui.job.value_kind));
        gtk_label_set_text(GTK_LABEL(ui.status),line);
        g_free(line);
    }
}
static void show_result(void) {
    Worker *w = &ui.job;
    if (!w->succeeded) {
        status(w->notice, w->notice == MSG_Cancelled ? "neutral" : "error");
        return;
    }
    if (w->op == VERIFY) {
        memcpy(ui.verified_patch, w->sha, sizeof ui.verified_patch);
        memcpy(ui.verified_base, w->base_sha, sizeof ui.verified_base);
    }
    result_status(w->notice, w->warning ? "warning" : "ok");
    gtk_label_set_text(GTK_LABEL(ui.value), w->value);
    gtk_widget_set_tooltip_text(ui.value, tr(w->value_kind));
    button_text(ui.copy, w->value_kind == MSG_MyId ? MSG_CopyId : MSG_CopyHash);
    gtk_widget_show(ui.message);
}

static void copy_result(GtkButton *b, gpointer data) {
    (void)b; (void)data;
    const char *s = gtk_label_get_text(GTK_LABEL(ui.value));
    if (!*s) return;
    gtk_clipboard_set_text(gtk_clipboard_get(GDK_SELECTION_CLIPBOARD), s, -1);
    result_status(ui.job.value_kind == MSG_MyId ? MSG_IdCopied : MSG_HashCopied, "ok");
}

static void language_labels(void);
static void switch_page(int page) {
    if (ui.job.pid || ui.page == page) return;
    ui.updating = true;
    if (ui.page >= 0 && ui.page < UI_ID)
        for (int k = 0; k < FIELDS; k++) {
            g_free(ui.saved[ui.page][k]);
            ui.saved[ui.page][k] = g_strdup(field(k));
        }
    ui.page = page;
    if (page < UI_ID) for (int k = 0; k < FIELDS; k++) fill(k, ui.saved[page][k]);
    ui.raw = page == UI_APPLY ? raw_path(field(FIELD_ONE)) : gtk_combo_box_get_active(GTK_COMBO_BOX(ui.combo)) == 1;
    ui.updating = false;
    clear_result();
    language_labels();
}
static void go_page(GtkButton *sender, gpointer data) {
    (void)sender;
    switch_page(GPOINTER_TO_INT(data));
}
static void changed(GtkEditable *edited, gpointer data) {
    (void)edited;
    if (ui.updating || ui.job.pid) return;
    clear_result();
    if (GTK_WIDGET(edited) == ui.classic) {
        gtk_label_set_text(GTK_LABEL(ui.key_detail), gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(ui.classic)) ? "ESP256" : "ESP256 + ML-DSA-65");
    }
    if (ui.page == UI_APPLY && GPOINTER_TO_INT(data) == FIELD_TWO) ui.verified_base[0] = 0;
    if (ui.page == UI_APPLY && GPOINTER_TO_INT(data) == FIELD_ONE) {
        ui.verified_patch[0] = ui.verified_base[0] = 0;
        gtk_widget_set_visible(ui.format,*field(0) != 0);
        gtk_widget_set_visible(ui.convert,*field(0) != 0);
        ui.updating = true;
        fill(FIELD_TRUST, "");
        fill(FIELD_OUTPUT, "");
        bool raw = valid_suffix(field(FIELD_ONE), true);
        ui.updating = false;
        if (raw != ui.raw) { ui.raw = raw; language_labels(); }
    }
}
static gboolean identify(GtkWidget *w, GdkEventFocus *e, gpointer data) {
    (void)w; (void)e; (void)data;
    if (ui.page != UI_APPLY || ui.updating || ui.job.pid) return FALSE;
    bool raw = raw_path(field(FIELD_ONE));
    if (raw != ui.raw) {
        ui.raw = raw;
        fill(FIELD_TRUST, "");
        language_labels();
    }
    return FALSE;
}
static void set_format(GtkComboBox *sender, gpointer data) {
    (void)data;
    if (ui.updating || ui.job.pid) return;
    ui.raw = gtk_combo_box_get_active(sender) == 1;
    const char *name = field(FIELD_OUTPUT);
    if (valid_suffix(name, !ui.raw)) {
        char *path = g_strdup(name);
        *strrchr(path, '.') = 0;
        char *new_name = g_strconcat(path, ui.raw ? ".xdelta" : ".ares", NULL);
        fill(FIELD_OUTPUT, new_name);
        g_free(new_name); g_free(path);
    }
    clear_result();
    language_labels();
}
static void set_language(GtkComboBox *sender, gpointer data) {
    (void)data;
    int lang = gtk_combo_box_get_active(sender);
    if (ui.updating || ui.job.pid || lang < 0 || lang >= 6) return;
    ui_language = lang;
    language_labels();
    if (gtk_widget_get_visible(ui.message)) show_result(); else clear_result();
}

static void language_labels(void) {
    ui.updating = true;
    int page = ui.page;
    bool apply = page == UI_APPLY, create = page == UI_CREATE;
    for (int k = 0; k < PAGES; k++) {
        button_text(ui.nav[k], pages[k]);
        gtk_button_set_always_show_image(GTK_BUTTON(ui.nav[k]),TRUE);
        gtk_button_set_image(GTK_BUTTON(ui.nav[k]),gtk_image_new_from_pixbuf(ui.icons[k + (page == k ? 4 : 0)]));
        GtkStyleContext *ctx = gtk_widget_get_style_context(ui.nav[k]);
        if (page == k) gtk_style_context_add_class(ctx,"selected");
        else gtk_style_context_remove_class(ctx,"selected");
    }
    gtk_widget_set_tooltip_text(ui.language, tr(MSG_Language));
    set(ui.title, titles[page]);
    set(ui.subtitle, apply ? MSG_UseCases : create ? MSG_NoOverwrite :
                       page == UI_ID ? MSG_PublishId : MSG_DesktopTitle);
    gtk_widget_set_visible(ui.format,apply && *field(0));
    gtk_label_set_text(GTK_LABEL(ui.format), ui.raw ? tr(MSG_Unsigned) : ".ares");
    gtk_widget_set_name(ui.format, ui.raw ? "warningBadge" : "badge");
    gtk_widget_set_visible(ui.combo, create);
    int choice = gtk_combo_box_get_active(GTK_COMBO_BOX(ui.combo));
    GtkComboBoxText *combo = GTK_COMBO_BOX_TEXT(ui.combo);
    gtk_combo_box_text_remove_all(combo);
    gtk_combo_box_text_append_text(combo, tr(MSG_SignedFormat));
    gtk_combo_box_text_append_text(combo, tr(MSG_RawFormat));
    gtk_combo_box_set_active(GTK_COMBO_BOX(combo), choice == 1);
    gtk_widget_set_visible(ui.key_box, page == UI_ID || (create && !ui.raw));
    button_text(ui.classic, MSG_ClassicOnly);
    gtk_label_set_text(GTK_LABEL(ui.key_detail), gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(ui.classic)) ? "ESP256" : "ESP256 + ML-DSA-65");
    gtk_widget_set_tooltip_text(ui.key_detail, tr(MSG_HybridDefault));
    gtk_widget_set_visible(ui.notes, page >= UI_ID);
    gtk_widget_set_visible(ui.bottom, page != UI_GUIDE);
    for (int k = 0; k < FIELDS; k++)
        gtk_widget_set_visible(ui.row[k], apply || (create && k != FIELD_TRUST));
    Message names[] = {apply ? MSG_Patch : MSG_Base, apply ? MSG_Base : MSG_Target, MSG_SaveAs,
                       ui.raw ? MSG_ExpectedHash : MSG_AuthorId};
    Message hints[] = {apply ? MSG_SelectPatchHint : MSG_BaseHint, apply ? MSG_BaseHint : MSG_TargetHint,
                       apply ? MSG_OutputHint : MSG_PatchOutputHint, ui.raw ? MSG_HashHint : MSG_IdHint};
    for (int k = 0; k < FIELDS; k++) {
        set(ui.label[k], names[k]);
        int icon = k == FIELD_TRUST ? (ui.raw ? 11 : 10) : k == FIELD_OUTPUT ? 9 : 8;
        gtk_entry_set_icon_from_pixbuf(GTK_ENTRY(ui.entry[k]),GTK_ENTRY_ICON_PRIMARY,ui.icons[icon]);
        gtk_entry_set_icon_activatable(GTK_ENTRY(ui.entry[k]),GTK_ENTRY_ICON_PRIMARY,FALSE);
        gtk_entry_set_placeholder_text(GTK_ENTRY(ui.entry[k]), tr(hints[k]));
        if (k < 3) button_text(ui.choose[k], k == FIELD_OUTPUT ? MSG_ChooseOutput : MSG_Browse);
    }
    Message headings[] = {MSG_ApplyPatch,MSG_AuthorId,MSG_CreatePatch,MSG_Format};
    Message notes[] = {MSG_GuideApply,MSG_Security,MSG_GuideCreate,MSG_GuideXdelta};
    if (page == UI_ID) {
        headings[0] = MSG_NoId; notes[0] = MSG_IdentityInfo;
        headings[1] = MSG_Secret; notes[1] = MSG_LocalKey;
    }
    for (int k = 0; k < 4; k++) {
        set(ui.heading[k], headings[k]);
        set(ui.text[k], notes[k]);
        gtk_widget_set_visible(ui.block[k], page == UI_GUIDE || k < 2);
    }
    button_text(ui.convert, ui.raw ? MSG_Import : MSG_Export);
    button_text(ui.verify, page == UI_ID ? MSG_ShowId : MSG_Verify);
    button_text(ui.primary, page == UI_ID ? MSG_NewId : titles[page]);
    gtk_widget_set_visible(ui.convert,apply && *field(0));
    gtk_widget_set_visible(ui.verify,apply || page == UI_ID);
    gtk_widget_set_tooltip_text(ui.entry[FIELD_TRUST], tr(MSG_Security));
    gtk_widget_set_tooltip_text(ui.verify, tr(page == UI_ID ? MSG_PublishId : MSG_GuideId));
    ui.updating = false;
}

static gboolean confirm(Message title, Message body, Message ok) {
    GtkWidget *dialog = gtk_message_dialog_new(GTK_WINDOW(ui.window),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT, GTK_MESSAGE_WARNING, GTK_BUTTONS_NONE,
        "%s", tr(title));
    gtk_message_dialog_format_secondary_text(GTK_MESSAGE_DIALOG(dialog), "%s", tr(body));
    gtk_dialog_add_buttons(GTK_DIALOG(dialog), tr(MSG_Cancel), GTK_RESPONSE_CANCEL, tr(ok), GTK_RESPONSE_OK, NULL);
    gtk_dialog_set_default_response(GTK_DIALOG(dialog),GTK_RESPONSE_CANCEL);
    int result = gtk_dialog_run(GTK_DIALOG(dialog));
    gtk_widget_destroy(dialog);
    return result == GTK_RESPONSE_OK;
}

static bool ask_key(char *secret, bool create, bool classic) {
    GtkWidget *dialog = gtk_dialog_new_with_buttons(tr(create ? MSG_NewId : MSG_Secret),GTK_WINDOW(ui.window),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,tr(MSG_Cancel),GTK_RESPONSE_CANCEL,
        tr(create ? MSG_NewId : MSG_Unlock),GTK_RESPONSE_OK,NULL);
    GtkWidget *content = gtk_dialog_get_content_area(GTK_DIALOG(dialog));
    margin(content,24,18);
    gtk_box_set_spacing(GTK_BOX(content),9);
    GtkWidget *hint = label(tr(create ? MSG_PasswordHint : MSG_LocalKey), NULL);
    wrap(hint);
    put(content,hint,FALSE);
    put(content,label(classic ? "ESP256" : "ESP256 + ML-DSA-65","note"),FALSE);
    GtkWidget *input[2];
    for (int i = 0; i <= create; i++) {
        input[i] = gtk_entry_new();
        gtk_entry_set_input_purpose(GTK_ENTRY(input[i]), GTK_INPUT_PURPOSE_PASSWORD);
        gtk_entry_set_visibility(GTK_ENTRY(input[i]),FALSE);
        gtk_entry_set_placeholder_text(GTK_ENTRY(input[i]),tr(i ? MSG_Again : MSG_Secret));
        gtk_entry_set_activates_default(GTK_ENTRY(input[i]),i == create);
        gtk_entry_set_width_chars(GTK_ENTRY(input[i]),38);
        put(content,input[i],FALSE);
    }
    gtk_dialog_set_default_response(GTK_DIALOG(dialog),GTK_RESPONSE_OK);
    gtk_widget_show_all(dialog);
    bool ok = false;
    while (gtk_dialog_run(GTK_DIALOG(dialog)) == GTK_RESPONSE_OK) {
        const char *entered = gtk_entry_get_text(GTK_ENTRY(input[0]));
        size_t len = strlen(entered);
        if (len >= 12 && len <= 510 && !strpbrk(entered,"\n\r") &&
            (!create || !strcmp(entered,gtk_entry_get_text(GTK_ENTRY(input[1]))))) {
            memcpy(secret, entered, len+1);
            ok = true;
            break;
        }
        set(hint,create ? MSG_PasswordMismatch : MSG_PasswordHint);
    }
    for (int k = 0; k <= create; k++) gtk_entry_set_text(GTK_ENTRY(input[k]),"");
    gtk_widget_destroy(dialog);
    return ok;
}

static char *picker(Message title, bool save, bool patch, const char *initial) {
    GtkFileChooserNative *dialog = gtk_file_chooser_native_new(tr(title),GTK_WINDOW(ui.window),
        save ? GTK_FILE_CHOOSER_ACTION_SAVE : GTK_FILE_CHOOSER_ACTION_OPEN,
        tr(save ? MSG_Save : MSG_SelectFile), tr(MSG_Cancel));
    GtkFileChooser *picker = GTK_FILE_CHOOSER(dialog);
    gtk_file_chooser_set_local_only(picker,TRUE);
    if (initial) gtk_file_chooser_set_current_name(picker,initial);
    if (patch) {
        GtkFileFilter *patches = gtk_file_filter_new();
        gtk_file_filter_set_name(patches, tr(MSG_PatchFiles));
        const char *patterns[]={"*.ares","*.xdelta","*.vcdiff","*.xdelta3","*.vcd",
                                "*.ARES","*.XDELTA","*.VCDIFF","*.XDELTA3","*.VCD",NULL};
        for (int i = 0; patterns[i]; i++) gtk_file_filter_add_pattern(patches,patterns[i]);
        gtk_file_chooser_add_filter(picker, patches);
        GtkFileFilter *all = gtk_file_filter_new();
        gtk_file_filter_set_name(all,tr(MSG_AllFiles));
        gtk_file_filter_add_pattern(all,"*");
        gtk_file_chooser_add_filter(picker, all);
    }
    char *name = NULL;
    if (gtk_native_dialog_run(GTK_NATIVE_DIALOG(dialog)) == GTK_RESPONSE_ACCEPT)
        name = gtk_file_chooser_get_filename(picker);
    g_object_unref(dialog);
    if (name && !g_utf8_validate(name,-1,NULL)) { g_free(name); name = NULL; status(MSG_BadPath,"error"); }
    return name;
}
static void browse(GtkButton *button, gpointer data) {
    (void)button;
    int k = GPOINTER_TO_INT(data);
    bool apply = ui.page == UI_APPLY, patch = apply && k == FIELD_ONE;
    if (ui.job.pid || ui.page >= UI_ID) return;
    const char *initial = k == FIELD_OUTPUT && !apply ? (ui.raw ? "patch.xdelta" : "patch.ares") : NULL;
    Message prompt = k == FIELD_OUTPUT ? MSG_SaveAs : patch ? MSG_OpenPatch :
                     (apply || !k) ? MSG_OriginalPicker : MSG_UpdatedPicker;
    char *file = picker(prompt,k == FIELD_OUTPUT,patch,initial);
    if (file) {
        fill(k,file);
        if (patch) { identify(NULL,NULL,NULL); language_labels(); }
        gtk_editable_set_position(GTK_EDITABLE(ui.entry[k]),-1);
        g_free(file);
    }
}

static void busy(bool active) {
    gtk_widget_set_sensitive(ui.header,!active);
    gtk_widget_set_sensitive(ui.body,!active);
    gtk_widget_set_sensitive(ui.verify,!active);
    gtk_widget_set_sensitive(ui.convert,!active);
    gtk_widget_set_visible(ui.progress,active);
    if (active) {
        gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(ui.progress),0);
        button_text(ui.primary,MSG_Cancel);
    } else {
        gtk_widget_set_sensitive(ui.primary,TRUE);
        language_labels();
    }
}

static Message select_source(unsigned slot, const char *path, bool compare) {
    if (!path || !*path) return MSG_Empty;
    struct stat current, *old = &ui.selected[slot];
    if (lstat(path, &current)) return compare ? MSG_InputChanged : MSG_OpenError;
    if (!S_ISREG(current.st_mode)) return compare ? MSG_InputChanged : MSG_RegularFile;
    if (compare) {
        if (current.st_dev != old->st_dev || current.st_ino != old->st_ino ||
            current.st_size != old->st_size ||
            current.st_mtim.tv_sec != old->st_mtim.tv_sec || current.st_mtim.tv_nsec != old->st_mtim.tv_nsec ||
            current.st_ctim.tv_sec != old->st_ctim.tv_sec || current.st_ctim.tv_nsec != old->st_ctim.tv_nsec)
            return MSG_InputChanged;
    } else *old = current;
    return MSG_Empty;
}

static Message selection(const Request *r, bool compare) {
    Message result = MSG_Empty;
    if (r->op == CREATE || r->op == APPLY || r->op == IMPORT)
        result = select_source(0,r->base,compare);
    if (result == MSG_Empty && (r->op == APPLY || r->op == IMPORT || r->op == EXPORT))
        result = select_source(1,r->patch,compare);
    if (result == MSG_Empty && (r->op == CREATE || (r->op == IMPORT && compare)))
        result = select_source(2,r->final,compare);
    return result;
}

static void start(Operation op, bool active);
static gboolean tick(gpointer data) {
    (void)data;
    if (!worker_poll(&ui.job)) {
        status(ui.job.stage,"neutral");
        gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(ui.progress),ui.job.progress);
        return G_SOURCE_CONTINUE;
    }
    busy(false);
    if (ui.closing) { gtk_widget_destroy(ui.window); return G_SOURCE_REMOVE; }
    if (ui.job.exit_code == 3 && !ui.retry &&
        (ui.job.op == APPLY || ui.job.op == IMPORT || ui.job.op == CREATE)) {
        bool applying = ui.job.op == APPLY;
        if (confirm(MSG_RiskTitle,applying ? MSG_RiskQuestion : MSG_AuthorRisk,
                    applying ? MSG_Save : MSG_Create)) start(ui.job.op,true);
        else status(MSG_Cancelled,"neutral");
    } else show_result();
    g_clear_pointer(&ui.import_reference,g_free);
    g_clear_pointer(&ui.import_output,g_free);
    return G_SOURCE_REMOVE;
}

static void start(Operation op, bool active) {
    if (ui.job.pid) return;
    ui.retry = active;
    clear_result();
    char *reference = NULL, *out = NULL;
    char *trust = g_strdup(field(FIELD_TRUST));
    g_strstrip(trust);
    char password[512] = {0};
    Request request = { .op=op, .raw=ui.raw, .classic=gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(ui.classic)),
        .verified_patch=ui.verified_patch, .verified_base=ui.verified_base,
        .active=active, .trust=trust, .base=field(ui.page == UI_CREATE ? FIELD_ONE : FIELD_TWO),
        .patch=field(FIELD_ONE), .final=field(FIELD_TWO), .output=field(FIELD_OUTPUT) };
    if (op == IMPORT && active) {
        request.final = ui.import_reference;
        request.output = ui.import_output;
    }
    Message error = selection(&request,active);
    if (error != MSG_Empty) { status(error,"error"); goto end; }
    if (!active && (op == EXPORT || op == IMPORT)) {
        if (!*request.patch) { status(MSG_NeedPatch,"error"); goto end; }
        if (op == IMPORT) {
            if (!*request.base) { status(MSG_NeedBase,"error"); goto end; }
            if (!confirm(MSG_ImportTitle, MSG_ImportQuestion, MSG_SelectFile)) goto end;
            reference = picker(MSG_Reference,false,false,NULL);
            if (!reference) goto end;
            request.final = reference;
            error = select_source(2,reference,false);
            if (error != MSG_Empty) { status(error,"error"); goto end; }
        } else if (!*trust) { status(MSG_NeedId,"error"); goto end; }
        out = picker(op == IMPORT ? MSG_SaveSigned : MSG_SaveRaw, true, false,
                     op == IMPORT ? "patch.ares" : "patch.xdelta");
        if (!out) goto end;
        request.output = out;
    }
    if (op == APPLY && request.raw && *request.base && *request.output && !active) {
        if (!confirm(MSG_Unsigned,*trust ? MSG_RawQuestion : MSG_Unpinned,MSG_Apply)) goto end;
        request.unsigned_ok = !*trust;
    }
    error = validate(&request);
    if (error != MSG_Empty) { status(error,"error"); goto end; }
    if (needs_key(&request) && !ask_key(password,op == KEYGEN,request.classic)) goto end;
    error = selection(&request,true);
    if (error != MSG_Empty) { status(error,"error"); goto end; }
    error = worker_start(&ui.job,&request,password);
    if (error != MSG_Empty) { status(error,"error"); goto end; }
    if (op == IMPORT && !active) {
        ui.import_reference = g_steal_pointer(&reference);
        ui.import_output = g_steal_pointer(&out);
    }
    status(MSG_Starting,"neutral");
    busy(true);
    g_timeout_add(45,tick,NULL);
end:
    clear_secret(password,sizeof password);
    g_free(reference);
    g_free(out);
    g_free(trust);
}

static void primary(GtkButton *sender, gpointer data) {
    (void)sender; (void)data;
    if (ui.job.pid) {
        worker_cancel(&ui.job);
        gtk_widget_set_sensitive(ui.primary,FALSE);
    } else if (ui.page != UI_GUIDE) {
        start(ui.page == UI_ID ? KEYGEN : ui.page == UI_CREATE ? CREATE : APPLY,false);
    }
}
static void verify(GtkButton *sender, gpointer data) {
    (void)sender; (void)data;
    start(ui.page == UI_ID ? SHOW_ID : VERIFY,false);
}
static void convert(GtkButton *sender, gpointer data) {
    (void)sender; (void)data;
    start(ui.raw ? IMPORT : EXPORT,false);
}

static gboolean shortcut(GtkWidget *w, GdkEventKey *e, gpointer user) {
    (void)w; (void)user;
    if (ui.job.pid) {
        if (e->keyval == GDK_KEY_Escape) { primary(NULL,NULL); return TRUE; }
        return FALSE;
    }
    guint k = gdk_keyval_to_lower(e->keyval);
    if ((e->state & GDK_MOD1_MASK) && k == GDK_KEY_l) {
        gtk_combo_box_popup(GTK_COMBO_BOX(ui.language));
        return TRUE;
    }
    if (e->state & GDK_CONTROL_MASK) {
        if (k == GDK_KEY_o && ui.page < UI_ID) { browse(NULL,NULL); return TRUE; }
        if (k >= GDK_KEY_1 && k <= GDK_KEY_4) { switch_page(k - GDK_KEY_1); return TRUE; }
        if (k == GDK_KEY_Return && ui.page < UI_ID) { primary(NULL,NULL); return TRUE; }
        if (k == GDK_KEY_v && ui.page == UI_APPLY && !*field(0) &&
            !GTK_IS_ENTRY(gtk_window_get_focus(GTK_WINDOW(ui.window)))) {
            gtk_widget_grab_focus(ui.entry[0]);
            gtk_editable_paste_clipboard(GTK_EDITABLE(ui.entry[0]));
            return TRUE;
        }
    }
    return FALSE;
}

static void dropped(GtkWidget *w, GdkDragContext *ctx, gint x, gint y,
                    GtkSelectionData *selection, guint info, guint time, gpointer data) {
    (void)w; (void)x; (void)y; (void)info; (void)data;
    bool ok = false;
    if (!ui.job.pid) {
        char **uris = gtk_selection_data_get_uris(selection);
        size_t n = uris ? g_strv_length(uris) : 0;
        if (n == 1 || n == 2) {
            char *a = g_filename_from_uri(uris[0],NULL,NULL);
            char *b = n == 2 ? g_filename_from_uri(uris[1],NULL,NULL) : NULL;
            if (a && g_utf8_validate(a,-1,NULL) &&
                (n == 1 || (b && g_utf8_validate(b,-1,NULL)))) {
                if (ui.page != UI_CREATE) switch_page(UI_APPLY);
                if (ui.page == UI_APPLY && b && (valid_suffix(b,true) || valid_suffix(b,false)) &&
                    !valid_suffix(a,true) && !valid_suffix(a,false)) {
                    char *tmp = a; a = b; b = tmp;
                }
                fill(FIELD_ONE,a);
                if (b) fill(FIELD_TWO,b);
                identify(NULL,NULL,NULL);
                language_labels();
                ok = true;
            } else status(MSG_BadPath,"error");
            g_free(a); g_free(b);
        } else status(MSG_DropCount,"error");
        g_strfreev(uris);
    }
    gtk_drag_finish(ctx,ok,FALSE,time);
}

static gboolean close_window(GtkWidget *w,GdkEvent *e,gpointer user) {
    (void)w; (void)e; (void)user;
    if (!ui.job.pid) return FALSE;
    ui.closing = true;
    worker_cancel(&ui.job);
    return TRUE;
}

static void build_header(GtkWidget *main) {
    ui.header = row(5);
    gtk_widget_set_name(ui.header,"header");
    put(main,ui.header,FALSE);
    GInputStream *stream = g_memory_input_stream_new_from_data(shield_png,(gssize)shield_size,NULL);
    GdkPixbuf *pix = gdk_pixbuf_new_from_stream(stream,NULL,NULL);
    if (pix) {
        gtk_window_set_icon(GTK_WINDOW(ui.window),pix);
        GdkPixbuf *small = gdk_pixbuf_scale_simple(pix,43,43,GDK_INTERP_BILINEAR);
        put(ui.header,gtk_image_new_from_pixbuf(small),FALSE);
        g_object_unref(small);
        g_object_unref(pix);
    }
    g_object_unref(stream);
    for (int k=0;k<15;k++) {
        stream = g_memory_input_stream_new_from_data(art_png[k],(gssize)art_size[k],NULL);
        int size = k == 12 ? 92 : 20;
        ui.icons[k] = gdk_pixbuf_new_from_stream_at_scale(stream,size,size,TRUE,NULL,NULL);
        if (k == 12 && ui.icons[k]) {
            GdkPixbuf *letters = gdk_pixbuf_new_subpixbuf(ui.icons[k],0,27,92,38);
            g_object_unref(ui.icons[k]);
            ui.icons[k] = letters;
        }
        g_object_unref(stream);
    }
    GtkWidget *mark = gtk_image_new_from_pixbuf(ui.icons[12]);
    gtk_widget_set_size_request(mark,92,48);
    gtk_widget_set_valign(mark,GTK_ALIGN_CENTER);
    gtk_widget_set_vexpand(mark,FALSE);
    gtk_widget_set_margin_end(mark,29);
    gtk_widget_set_margin_start(mark,3);
    put(ui.header,mark,FALSE);
    for (int k = 0; k < PAGES; k++) {
        ui.nav[k] = button(G_CALLBACK(go_page),k);
        put(ui.header,ui.nav[k],FALSE);
    }
    put(ui.header,row(0),TRUE);
    ui.language = gtk_combo_box_text_new();
    for (int k=0; k < 6; k++) gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(ui.language),language_names[k]);
    gtk_combo_box_set_active(GTK_COMBO_BOX(ui.language),ui_language);
    gtk_widget_set_valign(ui.language,GTK_ALIGN_CENTER);
    g_signal_connect(ui.language,"changed",G_CALLBACK(set_language),NULL);
    put(ui.header,ui.language,FALSE);
}

static void build_content(GtkWidget *parent) {
    ui.body = col(12);
    put(parent,ui.body,FALSE);
    GtkWidget *top = row(12);
    put(ui.body,top,FALSE);
    ui.title = label("","title");
    put(top,ui.title,TRUE);
    ui.format = label("","badge");
    gtk_widget_set_valign(ui.format,GTK_ALIGN_CENTER);
    put(top,ui.format,FALSE);
    ui.combo = gtk_combo_box_text_new();
    g_signal_connect(ui.combo,"changed",G_CALLBACK(set_format),NULL);
    put(top,ui.combo,FALSE);
    ui.subtitle = label("","caption");
    class_add(ui.subtitle,"note");
    wrap(ui.subtitle);
    put(ui.body,ui.subtitle,FALSE);
    for (int k = 0; k < FIELDS; k++) {
        ui.row[k] = col(5);
        ui.label[k] = label("",NULL);
        class_add(ui.label[k],"field");
        put(ui.row[k],ui.label[k],FALSE);
        GtkWidget *line = row(10);
        put(ui.row[k],line,FALSE);
        put(ui.body,ui.row[k],FALSE);
        GtkWidget *e = ui.entry[k] = gtk_entry_new();
        gtk_entry_set_max_length(GTK_ENTRY(e), k == FIELD_TRUST ? 512 : 8192);
        gtk_label_set_mnemonic_widget(GTK_LABEL(ui.label[k]),e);
        put(line,e,TRUE);
        g_signal_connect(e,"changed",G_CALLBACK(changed),GINT_TO_POINTER(k));
        if (k == FIELD_ONE) g_signal_connect(e,"focus-out-event",G_CALLBACK(identify),NULL);
        if (k < FIELD_TRUST) {
            ui.choose[k] = button(G_CALLBACK(browse),k);
            gtk_widget_set_size_request(ui.choose[k],132,-1);
            put(line,ui.choose[k],FALSE);
        }
    }
    ui.notes = col(22);
    gtk_widget_set_margin_top(ui.notes,12);
    for (int k=0;k<4;k++) {
        ui.block[k] = col(5);
        ui.heading[k] = label("","noteTitle");
        ui.text[k] = label("",NULL);
        wrap(ui.text[k]);
        put(ui.block[k],ui.heading[k],FALSE);
        put(ui.block[k],ui.text[k],FALSE);
        put(ui.notes,ui.block[k],FALSE);
    }
    put(ui.body,ui.notes,FALSE);
    ui.key_box = row(14);
    gtk_widget_set_name(ui.key_box,"keyBox");
    ui.classic = gtk_check_button_new_with_label("");
    ui.key_detail = label("",NULL);
    class_add(ui.key_detail,"note");
    put(ui.key_box,ui.classic,TRUE);
    put(ui.key_box,ui.key_detail,FALSE);
    gtk_widget_set_tooltip_text(ui.classic,"ESP256 / ESP256 + ML-DSA-65");
    g_signal_connect(ui.classic,"toggled",G_CALLBACK(changed),GINT_TO_POINTER(FIELD_TRUST));
    put(ui.body,ui.key_box,FALSE);
}
static void build_footer(GtkWidget *parent) {
    GtkWidget *area = col(5);
    put(parent,area,TRUE);
    ui.status = label("","neutral");
    wrap(ui.status);
    put(area,ui.status,FALSE);
    ui.message = row(8);
    ui.value = label("","value");
    gtk_label_set_selectable(GTK_LABEL(ui.value),TRUE);
    ui.copy = button(G_CALLBACK(copy_result),0);
    put(ui.message,ui.value,TRUE);
    put(ui.message,ui.copy,FALSE);
    put(area,ui.message,FALSE);
    ui.progress = gtk_progress_bar_new();
    put(area,ui.progress,FALSE);
    ui.bottom = row(10);
    gtk_widget_set_name(ui.bottom,"actions");
    ui.primary = button(G_CALLBACK(primary),0);
    gtk_widget_set_name(ui.primary,"primary");
    ui.verify = button(G_CALLBACK(verify),0);
    ui.convert = button(G_CALLBACK(convert),0);
    put(ui.bottom,ui.convert,FALSE);
    put(ui.bottom,row(0),TRUE);
    put(ui.bottom,ui.verify,FALSE);
    put(ui.bottom,ui.primary,FALSE);
    put(parent,ui.bottom,FALSE);
}

int main(int argc, char **argv) {
    struct rlimit core = {0,0};
    (void)setrlimit(RLIMIT_CORE,&core);
    umask(077);
    for (const gchar *const *locale = g_get_language_names(); *locale; ++locale)
        if (use_locale(*locale)) break;
    if (!ares_image_ok()) { fprintf(stderr, "%s\n", tr(MSG_ProgramChanged)); return 2; }
    if (!gtk_init_check(NULL,NULL)) { fputs("Ares: GTK display unavailable\n",stderr); return 2; }
    GtkCssProvider *css = gtk_css_provider_new();
    gtk_css_provider_load_from_data(css,skin,-1,NULL);
    gtk_style_context_add_provider_for_screen(gdk_screen_get_default(),GTK_STYLE_PROVIDER(css),
                                            GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_object_unref(css);
    ui.page = -1;
    ui.window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_widget_set_name(ui.window,"ares");
    gtk_window_set_title(GTK_WINDOW(ui.window),"Ares  ·  0.4.1");
    gtk_window_set_default_size(GTK_WINDOW(ui.window),872,649);
    gtk_window_set_position(GTK_WINDOW(ui.window),GTK_WIN_POS_CENTER);
    g_signal_connect(ui.window,"delete-event",G_CALLBACK(close_window),NULL);
    g_signal_connect(ui.window,"destroy",G_CALLBACK(gtk_main_quit),NULL);
    g_signal_connect(ui.window,"key-press-event",G_CALLBACK(shortcut),NULL);
    GtkTargetEntry target = {"text/uri-list",0,0};
    gtk_drag_dest_set(ui.window,GTK_DEST_DEFAULT_ALL,&target,1,GDK_ACTION_COPY);
    g_signal_connect(ui.window,"drag-data-received",G_CALLBACK(dropped),NULL);
    GtkWidget *root = col(0);
    gtk_container_add(GTK_CONTAINER(ui.window),root);
    build_header(root);
    GtkWidget *page = col(15);
    margin(page,36,23);
    put(root,page,TRUE);
    build_content(page);
    build_footer(page);
    gtk_widget_show_all(root);
    gtk_widget_hide(ui.progress);
    switch_page(UI_APPLY);
    if (argc > 3) status(MSG_DropCount,"error");
    else if (argc > 1 && (!g_utf8_validate(argv[1],-1,NULL) ||
             (argc == 3 && !g_utf8_validate(argv[2],-1,NULL)))) status(MSG_BadPath,"error");
    else if (argc > 1) {
        fill(0,argv[1]);
        if (argc == 3) fill(1,argv[2]);
        identify(NULL,NULL,NULL);
        language_labels();
    }
    gtk_widget_show(ui.window);
    gtk_widget_grab_focus(ui.entry[argc > 1 ? 1 : 0]);
    gtk_main();
    g_free(ui.import_reference);
    g_free(ui.import_output);
    for (int k=0;k<15;k++) g_clear_object(&ui.icons[k]);
    for (int p=0;p<2;p++) for (int k=0;k<FIELDS;k++) g_free(ui.saved[p][k]);
    return 0;
}
