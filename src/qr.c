/*
 * qr — Brisa QR (C12 do docs/28, 21/12/2026): mostra na tela um QR code grande para o celular ler.
 *   - Texto: qualquer texto (até 250 letras);
 *   - Link: endereço (sem "http" ganha "https://" na frente);
 *   - Wi-Fi: escolhe uma rede salva (/mnt/sd/wpa.conf) e gera o QR de conexão (WIFI:T:WPA;S:…;P:…;;). A senha só
 *     aparece na tela (mascarada, com o olho) e no QR; nada é gravado de novo; é zerada ao trocar de rede e ao sair.
 *     Rede salva só com a chave derivada (64 hex): o QR leva a chave (Android aceita; iPhone pode não aceitar).
 *     0.2 (22/12): 🔑 do Brisa Senhas: a senha original guardada no cofre substitui a chave derivada no QR, se conferir
 *     (PBKDF2 da senha + nome da rede = chave salva); ela só fica na memória, como a chave.
 *     0.3 (24/12): abas Texto/Link/Wi-Fi só com toque curto e parado (est_gesto_clique), como a lista de redes.
 *   - tocar no QR amplia (tela toda, branco); tocar de novo volta.
 * QR pela libqrencode (nível M, 8 bits/UTF-8). Leveza: sem temporizador; o QR é gerado só quando o texto muda.
 * Uso: qr [texto]   ·  Teste: QR_ESTADO=<arquivo> (estado + zonas; inclui o hash dos módulos, nunca a senha),
 * QR_WPA=<arquivo> (no lugar de /mnt/sd/wpa.conf). Ver qr-teste.c.
 */
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/Xatom.h>
#include <X11/keysym.h>
#include <cairo/cairo-xlib.h>
#include <qrencode.h>
#include <openssl/evp.h>
#include <signal.h>
#include <sys/select.h>
#include "estacao.h"
#include "idioma.h"
#include "texto-util.h"

static Display *d; static Window win; static int W = 800, H = 451, scr;
static cairo_surface_t *sup; static cairo_t *cr;
static volatile sig_atomic_t sair;

enum { Z_TEXTO = 1, Z_LINK, Z_WIFI, Z_CAMPO, Z_LIMPA, Z_QR, Z_OLHO, Z_AMPLO, Z_TECLADO, Z_CHAVE, Z_LISTA = 90, Z_REDE = 100 };
enum { M_TEXTO, M_LINK, M_WIFI };
static int modo = M_TEXTO, foco, teclado_vis, amplo, olho;
static char campo[2][256];
/* redes salvas: só nome e tipo na memória; a senha só da rede escolhida */
typedef struct { char ssid[128]; int aberta, hex; } Rede;
static Rede redes[16]; static int nredes, rede = -1; static char senha[128];
static int senha_cofre;   /* 1 = a senha é a original, vinda do cofre do Senhas (e conferida) */
static char aviso_chave[160];
static char conectada[128];
static double rol;
/* QR atual */
static QRcode *q; static char q_txt[600]; static int q_ok;
static double qx, qy, qs;   /* onde o QR foi desenhado (lado total, com a margem branca) */

static const char *wpa_arq(void) { const char *e = getenv("QR_WPA"); return e && *e ? e : "/mnt/sd/wpa.conf"; }
static void zera_senha(void) { memset(senha, 0, sizeof senha); olho = 0; est_ver_senha = 0; senha_cofre = 0; aviso_chave[0] = 0; }
/* a senha digitada (8–63 letras) gera a chave salva? WPA: PBKDF2-HMAC-SHA1(senha, ssid, 4096, 32 bytes) */
static int senha_confere(const char *p, const char *ssid, const char *hex) {
    size_t lp = strlen(p); if (lp < 8 || lp > 63 || strlen(hex) != 64) return 0;
    unsigned char k[32]; char h[65];
    if (!PKCS5_PBKDF2_HMAC_SHA1(p, (int)lp, (const unsigned char *)ssid, (int)strlen(ssid), 4096, 32, k)) return 0;
    for (int i = 0; i < 32; i++) snprintf(h + 2 * i, 3, "%02x", k[i]);
    int ok = !strcasecmp(h, hex); memset(k, 0, sizeof k); memset(h, 0, sizeof h); return ok;
}
static void teclado(int sim) {
    if (sim == teclado_vis) return;
    teclado_vis = sim;
    if (sim) est_foca(d, win);
    est_executa(sim ? "teclado mostrar" : "teclado esconder");
}
/* valor de "chave=..." numa linha do wpa.conf: entre aspas = texto; senão hex (ssid) ou hex64 (psk) */
static int valor(const char *l, char *o, size_t n, int *eh_hex) {
    *eh_hex = 0; o[0] = 0;
    if (*l == '"') { const char *f = strrchr(l + 1, '"'); if (!f) return 0; snprintf(o, n, "%.*s", (int)(f - l - 1), l + 1); return 1; }
    size_t k = strcspn(l, " \t\r\n"); *eh_hex = 1; snprintf(o, n, "%.*s", (int)k, l); return 1;
}
static void hex_texto(char *s) {   /* ssid gravado em hex (nome com acento) → texto */
    size_t n = strlen(s); if (n % 2) return;
    for (size_t i = 0; i < n; i++) if (!strchr("0123456789abcdefABCDEF", s[i])) return;
    for (size_t i = 0; i < n / 2; i++) { unsigned v; sscanf(s + 2 * i, "%2x", &v); s[i] = (char)v; }
    s[n / 2] = 0;
}
/* lê o wpa.conf: com pega >= 0, guarda a senha da rede de índice pega */
static void le_redes(int pega) {
    FILE *f = fopen(wpa_arq(), "r"); if (!f) { if (pega < 0) nredes = 0; return; }
    char l[512]; int k = -1, dentro = 0; Rede r; char psk[160]; int tem_psk = 0, hex = 0;
    if (pega < 0) nredes = 0;
    while (fgets(l, sizeof l, f)) {
        char *s = l; while (*s == ' ' || *s == '\t') s++;
        if (!strncmp(s, "network={", 9)) { dentro = 1; memset(&r, 0, sizeof r); tem_psk = 0; psk[0] = 0; continue; }
        if (!dentro) continue;
        if (*s == '}') {
            dentro = 0; k++;
            if (!tem_psk) r.aberta = 1;
            if (pega < 0 && nredes < 16 && r.ssid[0]) redes[nredes++] = r;
            if (pega == k) { snprintf(senha, sizeof senha, "%s", psk); }
            memset(psk, 0, sizeof psk);
            continue;
        }
        int h;
        if (!strncmp(s, "ssid=", 5)) { valor(s + 5, r.ssid, sizeof r.ssid, &h); if (h) hex_texto(r.ssid); }
        else if (!strncmp(s, "psk=", 4)) { valor(s + 4, psk, sizeof psk, &hex); tem_psk = 1; r.hex = hex; }
        else if (!strncmp(s, "key_mgmt=NONE", 13)) r.aberta = 1;
    }
    memset(l, 0, sizeof l); memset(psk, 0, sizeof psk);
    fclose(f);
}
/* escapa \ ; , : " para o formato WIFI: */
static void escapa(const char *s, char *o, size_t n) {
    size_t j = 0;
    for (; *s && j + 3 < n; s++) { if (strchr("\\;,:\"", *s)) o[j++] = '\\'; o[j++] = *s; }
    o[j] = 0;
}
static void gera(void) {
    char t[600] = "";
    if (modo == M_TEXTO) snprintf(t, sizeof t, "%s", campo[0]);
    else if (modo == M_LINK) {
        const char *l = campo[1]; while (*l == ' ') l++;
        if (*l && !strstr(l, "://") && strncmp(l, "mailto:", 7) && strncmp(l, "tel:", 4)) snprintf(t, sizeof t, "https://%s", l);
        else snprintf(t, sizeof t, "%s", l);
    } else if (rede >= 0 && rede < nredes) {
        char es[300], ep[300]; escapa(redes[rede].ssid, es, sizeof es); escapa(senha, ep, sizeof ep);
        if (redes[rede].aberta) snprintf(t, sizeof t, "WIFI:T:nopass;S:%s;;", es);
        else snprintf(t, sizeof t, "WIFI:T:WPA;S:%s;P:%s;;", es, ep);
        memset(ep, 0, sizeof ep);
    }
    if (q && !strcmp(t, q_txt)) { memset(t, 0, sizeof t); return; }
    if (q) { QRcode_free(q); q = NULL; }
    memset(q_txt, 0, sizeof q_txt); snprintf(q_txt, sizeof q_txt, "%s", t); memset(t, 0, sizeof t);
    q_ok = 1;
    if (q_txt[0]) { q = QRcode_encodeString(q_txt, 0, QR_ECLEVEL_M, QR_MODE_8, 1); if (!q) q_ok = 0; }
}
static unsigned long hash_qr(void) {   /* FNV-1a dos módulos (o teste compara com o que ele mesmo codifica) */
    unsigned long h = 1469598103UL; if (!q) return 0;
    for (int i = 0; i < q->width * q->width; i++) { h ^= (q->data[i] & 1); h *= 16777619UL; h &= 0xffffffffUL; }
    return h;
}

/* ---------------------------------------------------------------- desenho */
static void desenha_qr(double x, double y, double lado) {
    est_cor(cr, "#ffffff", 1); est_ret(cr, x, y, lado, lado, 10); cairo_fill(cr);
    qx = x; qy = y; qs = lado;
    if (!q) return;
    int nmod = q->width + 8;   /* 4 módulos de margem de cada lado */
    double m = floor(lado / nmod); if (m < 1) m = lado / nmod;
    double ox = x + (lado - m * q->width) / 2, oy = y + (lado - m * q->width) / 2;
    cairo_set_source_rgb(cr, 0, 0, 0);
    for (int r = 0; r < q->width; r++)
        for (int c = 0; c < q->width; c++)
            if (q->data[r * q->width + c] & 1) cairo_rectangle(cr, ox + c * m, oy + r * m, m, m);
    cairo_fill(cr);
    qx = ox; qy = oy; qs = m * q->width;   /* área dos módulos (para o teste conferir os pixels) */
}
static double zc0 = -1e9, zc1 = 1e9;
static void zona_l(double x, double y, double w, double h, int id) {
    double a = y > zc0 ? y : zc0, b = y + h < zc1 ? y + h : zc1;
    if (b - a >= 16) zona(x, a, w, b - a, id);
}
static void publica(void) {
    if (!tu_estado_abre("QR_ESTADO")) return;
    FILE *f = tu_est_f;
    { int ox = 0, oy = 0; Window ch; if (d) XTranslateCoordinates(d, win, DefaultRootWindow(d), 0, 0, &ox, &oy, &ch); fprintf(f, "origem=%d %d\n", ox, oy); }
    fprintf(f, "W=%d\nH=%d\nmodo=%s\nfoco=%d\nteclado=%d\namplo=%d\nredes=%d\nrede=%d\nolho=%d\n", W, H,
            modo == M_TEXTO ? "texto" : modo == M_LINK ? "link" : "wifi", foco, teclado_vis, amplo, nredes, rede, olho);
    fprintf(f, "texto=%s\nlink=%s\nqr_ok=%d\nqr_largura=%d\nqr_hash=%lu\nqr_area=%.0f %.0f %.0f\nsenha_len=%d\nsenha_cofre=%d\naviso_chave=%s\n",
            campo[0], campo[1], q_ok, q ? q->width : 0, hash_qr(), qx, qy, qs, (int)strlen(senha), senha_cofre, aviso_chave);
    if (modo != M_WIFI) fprintf(f, "qr_texto=%s\n", q_txt);   /* nunca a senha */
    for (int i = 0; i < nredes; i++) fprintf(f, "rede %d %s\n", i, redes[i].ssid);
    tu_estado_fecha();
}
static void tela_cheia(int sim) {   /* ampliado = tela cheia (sem a barra do sistema nem o título): QR maior para o celular ler */
    XEvent e; memset(&e, 0, sizeof e); e.xclient.type = ClientMessage; e.xclient.window = win;
    e.xclient.message_type = XInternAtom(d, "_NET_WM_STATE", False); e.xclient.format = 32;
    e.xclient.data.l[0] = sim ? 1 : 0; e.xclient.data.l[1] = XInternAtom(d, "_NET_WM_STATE_FULLSCREEN", False);
    XSendEvent(d, DefaultRootWindow(d), False, SubstructureRedirectMask | SubstructureNotifyMask, &e); XFlush(d);
}
static void desenha(void) {
    { static int cheio; if (amplo != cheio && d) { cheio = amplo; tela_cheia(amplo); } }
    if (!cr) return;
    if (idioma_confere() && d) est_janela_app(d, win, _("Código QR"), "qr");
    cairo_push_group(cr); zonas_limpa(); tema_carrega(); est_fundo(cr, W, H);
    gera();
    if (amplo) {
        est_cor(cr, "#ffffff", 1); cairo_paint(cr);
        double lado = (W < H ? W : H) - 16;
        if (q) {
            int nmod = q->width + 8; double m = floor(lado / nmod);
            double ox = (W - m * q->width) / 2, oy = (H - m * q->width) / 2;
            cairo_set_source_rgb(cr, 0, 0, 0);
            for (int r = 0; r < q->width; r++) for (int c = 0; c < q->width; c++)
                if (q->data[r * q->width + c] & 1) cairo_rectangle(cr, ox + c * m, oy + r * m, m, m);
            cairo_fill(cr); qx = ox; qy = oy; qs = m * q->width;
        }
        zona(0, 0, W, H, Z_AMPLO);
        cairo_pop_group_to_source(cr); cairo_paint(cr); cairo_surface_flush(sup); if (d) XFlush(d); publica();
        return;
    }
    /* abas */
    double m = 10, bh = 52, y = 8;
    est_cor(cr, T.barra, 1); cairo_rectangle(cr, 0, 0, W, bh + 16); cairo_fill(cr);
    const char *ab[3] = {_("Texto"), _("Link"), _("Wi-Fi")};
    double aw = (W - 4 * m) / 3;
    for (int i = 0; i < 3; i++) {
        double ax = m + i * (aw + m);
        if (i == modo) { est_cor(cr, "#ffffff", 1); est_ret(cr, ax, y, aw, bh, bh / 2); cairo_fill(cr); est_cor(cr, T.barra, 1); est_texto(cr, ab[i], ax + aw / 2, y + bh / 2 + 6, 17, 1, 1, aw - 16); }
        else est_pilula(cr, ax, y, aw, bh, ab[i], "#ffffff", 1, 17);
        zona(ax, y, aw, bh, Z_TEXTO + i);
    }
    y = bh + 16 + 10;
    int pais = W > H * 1.15;
    double area_h = H - y - m;
    double lado = pais ? (area_h < W * 0.5 ? area_h : W * 0.5) : (W - 2 * m);
    double colw = pais ? W - 3 * m - lado : W - 2 * m;
    if (!pais) { double sobra = H - y - m - (modo == M_WIFI ? 200 : 120); if (lado > sobra) lado = sobra; }
    if (lado < 60) lado = 60;
    double qx0 = pais ? W - m - lado : (W - lado) / 2, qy0 = pais ? y : H - m - lado;
    if (modo != M_WIFI) {
        char *c = campo[modo];
        double fh = 56, fw = colw - 64;
        est_cartao(cr, m, y, fw, fh, 0);
        if (foco) { est_cor(cr, T.destaque, 1); cairo_set_line_width(cr, 2.5); est_ret(cr, m + 1.5, y + 1.5, fw - 3, fh - 3, 13); cairo_stroke(cr); }
        double tx = m + 14, tw = fw - 28 - (c[0] ? 40 : 0);
        if (!c[0] && !foco) { est_cor(cr, T.texto2, 0.8); est_texto(cr, modo == M_TEXTO ? _("Toque e digite um texto") : _("Toque e digite o endereço"), tx, y + fh / 2 + 6, 16, 0, 0, tw); }
        else {
            if (foco) est_mt_campo(cr, c, NULL, tx, y + fh / 2 + 6, 16, tw, y + 10, fh - 20);
            est_cor(cr, T.texto, 1); EST_TEXTO_RESPONSIVO = 0; double lw = est_texto(cr, c, tx, y + fh / 2 + 6, 16, 0, 0, tw); EST_TEXTO_RESPONSIVO = 1;   /* campo: o est_mt_campo usa o mesmo desenho */
            if (foco && !est_mt.tudo) { est_cor(cr, T.destaque, 1); cairo_rectangle(cr, tx + lw + 2, y + 12, 2, fh - 24); cairo_fill(cr); }
        }
        zona(m, y, fw - (c[0] ? 44 : 0), fh, Z_CAMPO);
        if (c[0]) {
            double cx = m + fw - 24, cy = y + fh / 2; est_cor(cr, T.texto2, 1); cairo_set_line_width(cr, 2.4);
            cairo_move_to(cr, cx - 7, cy - 7); cairo_line_to(cr, cx + 7, cy + 7); cairo_move_to(cr, cx + 7, cy - 7); cairo_line_to(cr, cx - 7, cy + 7); cairo_stroke(cr);
            zona(m + fw - 48, y, 48, fh, Z_LIMPA);
        }
        double kx = m + fw + 8, kw = colw - fw - 8;
        est_ret(cr, kx, y, kw, fh, 14); est_cor(cr, teclado_vis ? T.destaque : T.lateral, 1); cairo_fill(cr);
        est_glifo(cr, "teclado", kx + kw / 2, y + fh / 2, 28, teclado_vis ? "#ffffff" : T.texto2, 1); zona(kx, y, kw, fh, Z_TECLADO);
        if (pais || H - y - fh > lado + 70) {
            est_cor(cr, T.texto2, 1);
            const char *dica = !q_ok ? _("Texto longo demais para um QR code.") : c[0] ? _("Aponte a câmera do celular para o código. Toque nele para ampliar.") : modo == M_TEXTO ? _("O código aparece enquanto você digita.") : _("Ex.: brisa.app/ajuda — o https:// entra sozinho.");
            if (pais) {
                /* dica em até 3 linhas na coluna da esquerda */
                char b[300]; snprintf(b, sizeof b, "%s", dica); double ly = y + fh + 34; char *p = b;
                while (*p && ly < H - 10) {
                    char lin[300]; int k = 0, ult = -1; cairo_select_font_face(cr, "DejaVu Sans", 0, 0); cairo_set_font_size(cr, 14 * EST_FONTE);
                    int np = (int)strlen(p);
                    for (int i = 0; i < np; ) {   /* letra a letra (UTF-8 inteiro: meia letra deixa o cairo em erro) */
                        int j = tu_prox(p, i, np); memcpy(lin, p, j); lin[j] = 0;
                        cairo_text_extents_t te; cairo_text_extents(cr, lin, &te); if (te.x_advance > colw - 8 && i > 0) break;
                        if (p[i] == ' ') ult = i;
                        k = j; i = j;
                    }
                    if (p[k] && ult > 0) k = ult + 1;
                    snprintf(lin, sizeof lin, "%.*s", k, p); est_texto(cr, lin, m + 4, ly, 14, 0, 0, colw - 8); p += k; ly += 22;
                }
            } else est_texto(cr, dica, m + 4, y + fh + 30, 13, 0, 0, colw - 8);
        }
    } else {
        /* Wi-Fi: lista de redes salvas + senha */
        double ly = y, ih = 58;
        double lista_h = pais ? area_h - 70 : H - y - lado - 2 * m - 70;
        if (!nredes) { est_cor(cr, T.texto2, 1); est_texto(cr, _("Nenhuma rede Wi-Fi salva."), m + 4, ly + 30, 15, 0, 0, colw); }
        double maxrol = nredes * ih - lista_h; if (maxrol < 0) maxrol = 0;
        if (rol > maxrol) rol = maxrol;
        if (rol < 0) rol = 0;
        cairo_save(cr); cairo_rectangle(cr, 0, ly, colw + m, lista_h); cairo_clip(cr); zc0 = ly; zc1 = ly + lista_h;
        zona(m, ly, colw, lista_h, Z_LISTA);
        for (int i = 0; i < nredes; i++) {
            double iy = ly + i * ih - rol; if (iy + ih < ly || iy > ly + lista_h) continue;
            int sel = i == rede;
            est_cartao(cr, m, iy, colw, ih - 8, 0);
            if (sel) { est_cor(cr, T.destaque, 1); cairo_set_line_width(cr, 3); est_ret(cr, m + 1.5, iy + 1.5, colw - 3, ih - 11, 13); cairo_stroke(cr); }
            est_glifo(cr, "wifi", m + 26, iy + (ih - 8) / 2, 24, sel ? T.destaque : T.texto2, 1);
            est_cor(cr, T.texto, 1); est_texto(cr, redes[i].ssid, m + 48, iy + (ih - 8) / 2 + 6, 16, sel, 0, colw - 60 - (strcmp(redes[i].ssid, conectada) ? 0 : 110));
            if (!strcmp(redes[i].ssid, conectada)) { est_cor(cr, T.ok, 1); est_texto(cr, _("conectada"), m + colw - 12, iy + (ih - 8) / 2 + 5, 12, 1, 2, 100); }
            zona_l(m, iy, colw, ih - 8, Z_REDE + i);
        }
        cairo_restore(cr);
        /* senha */
        double sy = ly + lista_h + 6;
        if (est_tlog_ok) est_tlog(cr, "⧉camada", 0, 0, 0, 0, 0, 0, 0);   /* F6: a lista acima é cortada (clip); o campo da senha fica fora dela */
        if (rede >= 0 && rede < nredes) {
            est_cartao(cr, m, sy, colw, 56, 0);
            if (redes[rede].aberta) { est_cor(cr, T.texto2, 1); est_texto(cr, _("Rede aberta (sem senha)"), m + 14, sy + 34, 15, 0, 0, colw - 28); }
            else {
                char mask[160]; int n = (int)strlen(senha); if (n > 40) n = 40;
                if (olho) snprintf(mask, sizeof mask, "%s", senha); else { for (int i = 0; i < n; i++) memcpy(mask + 3 * i, "•", 3); mask[3 * n] = 0; }
                est_cor(cr, T.texto2, 1); double lw = est_texto(cr, _("Senha:"), m + 14, sy + 34, 14, 0, 0, 90);
                est_cor(cr, T.texto, 1); est_texto(cr, mask, m + 22 + lw, sy + 34, redes[rede].hex && olho ? 11 : 15, 0, 0, colw - lw - (redes[rede].hex && !senha_cofre && est_tem_senhas() ? 145 : 90));
                memset(mask, 0, sizeof mask);
                cairo_new_path(cr); est_olho(cr, m + colw - 54, sy + 6, 44); zona(m + colw - 56, sy, 56, 56, Z_OLHO);
                int chave = redes[rede].hex && !senha_cofre && est_tem_senhas();
                if (chave) { cairo_new_path(cr); est_chave(cr, m + colw - 106, sy + 6, 44); zona(m + colw - 108, sy, 52, 56, Z_CHAVE); }   /* 🔑 do Senhas */
                const char *nota = aviso_chave[0] ? aviso_chave : senha_cofre ? _("Senha original (do Senhas): o iPhone também lê.")
                                 : redes[rede].hex ? (chave ? _("Salva só a chave derivada: Android lê; iPhone pode não ler. 🔑 = senha original do Senhas.")
                                                            : _("Salva só a chave derivada: Android lê; iPhone pode não ler.")) : "";
                if (nota[0]) { est_cor(cr, aviso_chave[0] ? T.perigo : T.texto2, 1); est_texto(cr, nota, m + 4, sy + 74, 12, 0, 0, colw - 8); }
            }
        } else if (nredes) { est_cor(cr, T.texto2, 1); est_texto(cr, _("Escolha a rede para gerar o código."), m + 4, sy + 30, 14, 0, 0, colw - 8); }
    }
    desenha_qr(qx0, qy0, lado);
    if (q) zona(qx0, qy0, lado, lado, Z_QR);
    else { est_cor(cr, "#90a4ae", 1); est_glifo(cr, modo == M_WIFI ? "wifi" : "grade", qx0 + lado / 2, qy0 + lado / 2, lado * 0.3, "#b0bec5", 1); }
    if (modo != M_WIFI) est_mt_desenha(cr, W, H);
    cairo_pop_group_to_source(cr); cairo_paint(cr); cairo_surface_flush(sup); if (d) XFlush(d);
    publica();
}

static void escolhe_modo(int m) {
    if (m == modo) return;
    if (modo == M_WIFI) { zera_senha(); rede = -1; }
    modo = m; foco = 0; est_mt.tudo = 0; est_mt.aberto = 0; teclado(0); rol = 0;
    if (m == M_WIFI) { le_redes(-1); est_wifi("ssid", conectada, sizeof conectada); }
}
static void toque(int z) {
    if (amplo) { amplo = 0; return; }
    if (est_mt.aberto && modo != M_WIFI) { est_mt_toque(z, d, win, campo[modo], sizeof campo[0]); return; }
    switch (z) {
    case Z_TEXTO: case Z_LINK: case Z_WIFI: escolhe_modo(z - Z_TEXTO); return;
    case Z_CAMPO: if (!foco) { foco = 1; teclado(1); } return;
    case Z_LIMPA: campo[modo][0] = 0; est_mt.tudo = 0; return;
    case Z_TECLADO: if (teclado_vis) { teclado(0); foco = 0; } else { foco = 1; teclado(1); } return;
    case Z_QR: amplo = 1; foco = 0; teclado(0); return;
    case Z_OLHO: olho = !olho; est_ver_senha = olho; return;
    case Z_CHAVE:
        if (rede >= 0 && rede < nredes && redes[rede].hex) {
            char p[128] = "";
            if (est_senha_do_cofre(d, win, p, sizeof p)) {
                if (senha_confere(p, redes[rede].ssid, senha)) { snprintf(senha, sizeof senha, "%s", p); senha_cofre = 1; aviso_chave[0] = 0; }
                else snprintf(aviso_chave, sizeof aviso_chave, "%s", _("A senha escolhida no Senhas não é a desta rede (o QR continua com a chave salva)."));
            }
            memset(p, 0, sizeof p); olho = 0; est_ver_senha = 0;
        }
        return;
    }
    if (z >= Z_REDE && z < Z_REDE + nredes) { zera_senha(); rede = z - Z_REDE; le_redes(rede); return; }
    if (foco) { foco = 0; est_mt.tudo = 0; teclado(0); }
}
static void tecla(XKeyEvent *k) {
    char b[16]; KeySym ks; XLookupString(k, b, sizeof b, &ks, NULL);
    if (ks == XK_Escape) { if (amplo) amplo = 0; else if (foco) { foco = 0; teclado(0); } else sair = 1; return; }
    if (modo == M_WIFI || !foco) {
        if (modo != M_WIFI && !(k->state & ControlMask)) { char u[8]; if (tu_utf8_de_keysym(ks, u) > 0) { foco = 1; teclado(1); } else return; }
        else return;
    }
    char *c = campo[modo]; size_t l = strlen(c);
    if (est_tecla_colar(k)) { est_mt_cola(d, win, c, sizeof campo[0]); for (char *p = c; *p; p++) if (*p == '\n' || *p == '\r' || *p == '\t') *p = ' '; return; }
    if (ks == XK_BackSpace) { if (!est_mt_substitui(c)) { l = tu_ant(c, (int)l); c[l] = 0; } return; }
    if (ks == XK_Return || ks == XK_KP_Enter) { foco = 0; teclado(0); return; }
    if (k->state & ControlMask) return;
    char u[8]; int n = tu_utf8_de_keysym(ks, u);
    if (n > 0) { if (est_mt_substitui(c)) l = strlen(c); if (l + n < sizeof campo[0] - 6) { memcpy(c + l, u, n); c[l + n] = 0; } }
}

static void ao_sinal(int s) { (void)s; sair = 1; }
/* prévia sem X (F6, 24/12): QR_PNG=saida.png [QR_W/_H] [QR_TELA=0 texto|1 link vazio|2 Wi-Fi]; dados fixos */
static int previa(const char *png) {
    tema_carrega(); idioma_inicia("qr");
    if (getenv("QR_W")) W = atoi(getenv("QR_W"));
    if (getenv("QR_H")) H = atoi(getenv("QR_H"));
    sup = cairo_image_surface_create(CAIRO_FORMAT_RGB24, W, H); cr = cairo_create(sup);
    int t = getenv("QR_TELA") ? atoi(getenv("QR_TELA")) : 0;
    snprintf(campo[0], sizeof campo[0], "Reunião de fim de ano: sexta, 19h, na casa da Joana");
    if (t == 1) modo = M_LINK;
    else if (t == 2) {
        modo = M_WIFI; nredes = 3; snprintf(redes[0].ssid, 128, "Brisa Convidados"); redes[0].hex = 1;
        snprintf(redes[1].ssid, 128, "Casa da Vó Maria — 5 GHz"); snprintf(redes[2].ssid, 128, "Café"); redes[2].aberta = 1;
        snprintf(conectada, sizeof conectada, "Brisa Convidados"); rede = 0;
        snprintf(senha, sizeof senha, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    }
    desenha(); cairo_surface_write_to_png(sup, png); return 0;
}
int main(int argc, char **argv) {
    EST_TEXTO_RESPONSIVO = 1;   /* F6 (24/12): rótulos com limite abreviam / "…" em vez de encolher sem fim */
    if (getenv("QR_PNG")) return previa(getenv("QR_PNG"));
    if (!(d = XOpenDisplay(NULL))) { fprintf(stderr, "qr: sem DISPLAY\n"); return 1; }
    tema_carrega();
    if (est_unico(d, "qr", argc > 1)) return 0;
    idioma_inicia("qr");
    struct sigaction sg; memset(&sg, 0, sizeof sg); sg.sa_handler = ao_sinal; sigaction(SIGTERM, &sg, NULL); sigaction(SIGINT, &sg, NULL); sigaction(SIGHUP, &sg, NULL);
    signal(SIGCHLD, SIG_IGN);
    if (argc > 1) { snprintf(campo[0], sizeof campo[0], "%s", argv[1]); if (strstr(argv[1], "://")) { snprintf(campo[1], sizeof campo[1], "%s", argv[1]); modo = M_LINK; } }
    scr = DefaultScreen(d); W = DisplayWidth(d, scr); H = DisplayHeight(d, scr);
    win = XCreateSimpleWindow(d, RootWindow(d, scr), 0, 0, W, H, 0, 0, BlackPixel(d, scr));
    est_janela_app(d, win, _("Código QR"), "qr");
    { long pid = getpid(); XChangeProperty(d, win, XInternAtom(d, "_NET_WM_PID", False), XA_CARDINAL, 32, PropModeReplace, (unsigned char *)&pid, 1); }
    XSelectInput(d, win, ExposureMask | ButtonPressMask | ButtonReleaseMask | ButtonMotionMask | StructureNotifyMask | KeyPressMask);
    XMapRaised(d, win); est_mt_liga(d, win, desenha);
    sup = cairo_xlib_surface_create(d, win, DefaultVisual(d, scr), W, H); cr = cairo_create(sup);
    int alvo = -1, py0 = 0, arrastou = 0; double rol0 = 0; XEvent e; EstGesto gst = {0};
    while (!sair) {
        while (!XPending(d) && !sair) {
            fd_set fs; FD_ZERO(&fs); FD_SET(ConnectionNumber(d), &fs);
            select(ConnectionNumber(d) + 1, &fs, NULL, NULL, NULL);
        }
        if (sair) break;
        XNextEvent(d, &e);
        if (est_pediu_fechar(&e)) break;
        if (e.type == Expose && e.xexpose.count == 0) desenha();
        else if (e.type == ConfigureNotify && (e.xconfigure.width != W || e.xconfigure.height != H)) {
            W = e.xconfigure.width; H = e.xconfigure.height; cairo_xlib_surface_set_size(sup, W, H); desenha();
        } else if (e.type == KeyPress) { tecla(&e.xkey); desenha(); }
        else if (e.type == ButtonPress && e.xbutton.button == 3) {   /* segurar no campo: seleção */
            int z = zona_em(e.xbutton.x, e.xbutton.y);
            if (z == Z_CAMPO && modo != M_WIFI && !est_mt.aberto) { if (!foco) { foco = 1; teclado(1); desenha(); } est_mt_abre(e.xbutton.x, e.xbutton.y, 0); alvo = -2; desenha(); }
        } else if (e.type == ButtonPress && e.xbutton.button == 1) {
            if (modo != M_WIFI && est_mt_aperta(e.xbutton.x, e.xbutton.y)) { alvo = -2; continue; }
            alvo = zona_em(e.xbutton.x, e.xbutton.y); py0 = e.xbutton.y; arrastou = 0; rol0 = rol;
            est_gesto_aperta(&gst, &e.xbutton);   /* 23/12 (NO6): toque × rolagem */
            if (alvo >= 0 && alvo != Z_LISTA && alvo != Z_AMPLO) { est_realca(cr, sup, e.xbutton.x, e.xbutton.y); XFlush(d); }
        } else if (e.type == MotionNotify && alvo >= 0) {
            while (XCheckTypedWindowEvent(d, win, MotionNotify, &e)) ;
            est_gesto_move(&gst, e.xmotion.x, e.xmotion.y);
            int dy = e.xmotion.y - py0;
            if (modo == M_WIFI && (alvo == Z_LISTA || alvo >= Z_REDE) && (arrastou || abs(dy) > 14)) { arrastou = 1; rol = rol0 - dy; desenha(); }
        } else if (e.type == ButtonRelease && e.xbutton.button == 1) {
            if (alvo == -2) { alvo = -1; desenha(); continue; }
            int z = zona_em(e.xbutton.x, e.xbutton.y);
            int gclique = est_gesto_clique(&gst, &e.xbutton);   /* 23/12 (NO6): item da lista só com toque curto e parado */
            /* 24/12: as abas também só com toque curto e parado (o "soluço" no fim de uma rolagem da lista apertava a aba Texto) */
            int protegido = (alvo >= Z_REDE && modo == M_WIFI) || (alvo >= Z_TEXTO && alvo <= Z_WIFI);
            if (!arrastou && alvo != -1 && (est_mt.aberto || (protegido ? gclique && z == alvo : z == alvo))) toque(est_mt.aberto ? z : alvo);
            else if (!arrastou && alvo == -1) toque(-1);
            alvo = -1; arrastou = 0; desenha();
        }
    }
    zera_senha(); memset(q_txt, 0, sizeof q_txt); if (q) QRcode_free(q);
    if (teclado_vis) est_executa("teclado esconder");
    cairo_destroy(cr); cairo_surface_destroy(sup);
    XDestroyWindow(d, win); XCloseDisplay(d);
    return 0;
}
