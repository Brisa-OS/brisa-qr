/*
 * qr-teste — teste automático do Brisa QR (C12, 21/12/2026; DIRETRIZ BÁSICA de 20/12).
 * Roda no tablet por SSH, com ninguém tocando:   DISPLAY=:0 qr-teste
 * Confere de verdade o código: codifica o mesmo texto com a libqrencode e compara (1) o hash dos módulos publicado
 * pelo app e (2) os PIXELS da tela, módulo por módulo (captura do X), na tela normal e na ampliada.
 * Passos: abas, digitar com acento, ✕, colar, link sem https, ampliar, redes salvas (wpa.conf de teste em /tmp:
 * senha com ";" escapado, rede aberta, rede só com a chave derivada), olho, senha nunca no estado nem gravada,
 * 🔑 do Senhas (0.2, 22/12: "senhas" de mentira no PATH; senha errada avisa, a certa vira a senha original no QR),
 * abas e lista protegidas contra o toque no fim da rolagem (Q13b/Q13c), texto longo, CPU/RAM em repouso, instância única, SIGTERM, idioma en, retrato.
 * Relatório: /tmp/qr-teste.txt. Variáveis: QR_BIN (padrão "qr"), RETRATO=0, ESTACAO_IDIOMAS.
 */
#include "teste-toque.h"
#include <qrencode.h>
#include <openssl/evp.h>

static char BIN[300], WPA[300]; static pid_t app; static int H0;   /* altura da janela sem o teclado (Q1) */
static char SENHA_CASA[40], SENHA_ESC[48];   /* aleatória a cada rodada ("minha senha;NNNNN"), ver Q19 */
static char PSK_HEX[65];   /* chave derivada de SENHA_ESCR + "Escritório" (PBKDF2, como o wpa_passphrase) */
static const char *SENHA_ESCR = "senha do escritorio 1";
static char STUB_DIR[300], RESPOSTA[300];
static void resposta(const char *t) { FILE *f = fopen(RESPOSTA, "w"); if (f) { fprintf(f, "%s\n", t); fclose(f); } }

static int toca(int id) { int x, y; tt_est_le(); if (!tt_zona(id, &x, &y)) return 0; tt_toque(x, y); return 1; }
/* Q13b: escolher uma rede não tem "voltar"; sair da aba Wi-Fi e voltar zera a escolha (rede=-1) */
static void sai_wifi(void) { toca(1); tt_espera("modo", "texto", 1500); toca(3); tt_espera("modo", "wifi", 1500); }
/* Q13c: o modo saiu do Wi-Fi? (volta para ele e espera a janela de emenda passar) */
static int modo_mudou(void) {
    tt_ms(400); tt_est_le(); if (!strcmp(tt_est("modo"), "wifi")) return 0;
    toca(3); tt_espera("modo", "wifi", 1500); tt_ms(300); return 1;
}
static pid_t abre(const char *idioma, const char *arg) {
    char e1[400], e2[400], e3[64] = "ESTACAO_IDIOMA=pt";
    snprintf(e1, sizeof e1, "QR_ESTADO=%s", tt_estado); snprintf(e2, sizeof e2, "QR_WPA=%s", WPA);
    if (idioma) snprintf(e3, sizeof e3, "ESTACAO_IDIOMA=%s", idioma);
    char e4[900]; snprintf(e4, sizeof e4, "PATH=%s:%s", STUB_DIR, getenv("PATH") ? getenv("PATH") : "/usr/bin:/bin");
    char *env[] = {e1, e2, e3, e4, NULL}; char *argv[] = {BIN, (char *)arg, NULL};
    unlink(tt_estado);
    pid_t p = tt_lanca(argv, env); tt_app = p; tt_classe = "qr";
    for (int i = 0; i < 100 && !tt_existe(tt_estado); i++) tt_ms(80);
    tt_ms(700); tt_est_le();
    return p;
}
static unsigned long hash_de(const char *t, int *largura) {
    QRcode *q = QRcode_encodeString(t, 0, QR_ECLEVEL_M, QR_MODE_8, 1); if (!q) { *largura = 0; return 0; }
    unsigned long h = 1469598103UL;
    for (int i = 0; i < q->width * q->width; i++) { h ^= (q->data[i] & 1); h *= 16777619UL; h &= 0xffffffffUL; }
    *largura = q->width; QRcode_free(q); return h;
}
/* confere os pixels da tela contra a matriz do texto t (centro de cada módulo); devolve módulos errados */
static int pixels_errados(const char *t, int *total) {
    QRcode *q = QRcode_encodeString(t, 0, QR_ECLEVEL_M, QR_MODE_8, 1); *total = 0; if (!q) return -1;
    double ax, ay, as; int ox = 0, oy = 0; sscanf(tt_est("origem"), "%d %d", &ox, &oy);
    if (sscanf(tt_est("qr_area"), "%lf %lf %lf", &ax, &ay, &as) != 3 || as < q->width) { QRcode_free(q); return -1; }
    XImage *im = XGetImage(tt_d, tt_raiz, 0, 0, tt_W, tt_H, AllPlanes, ZPixmap); if (!im) { QRcode_free(q); return -1; }
    double m = as / q->width; int erros = 0;
    for (int r = 0; r < q->width; r++) for (int c = 0; c < q->width; c++) {
        int x = (int)(ox + ax + (c + 0.5) * m), y = (int)(oy + ay + (r + 0.5) * m);
        if (x < 0 || y < 0 || x >= tt_W || y >= tt_H) { erros++; continue; }
        unsigned long px = XGetPixel(im, x, y);
        int escuro = im->bits_per_pixel == 16 ? (((px >> 11) & 31) < 8) : (((px >> 16) & 255) < 64);
        if (escuro != (q->data[r * q->width + c] & 1)) erros++;
        (*total)++;
    }
    XDestroyImage(im); QRcode_free(q); return erros;
}
static int confere(const char *id, const char *desc, const char *t) {
    tt_est_le(); int lw; unsigned long h = hash_de(t, &lw); int tot = 0, err = pixels_errados(t, &tot);
    char hs[32]; snprintf(hs, sizeof hs, "%lu", h);
    return tt_passo(id, desc, !strcmp(tt_est("qr_hash"), hs) && tt_est_int("qr_largura") == lw && err == 0 && tot > 0,
                    "hash %s (esperado %s), %s módulos, pixels errados %d de %d", tt_est("qr_hash"), hs, tt_est("qr_largura"), err, tot);
}
static int alvos_pequenos(char *det, size_t n) {
    int ruins = 0; det[0] = 0;
    for (const char *l = tt_est_buf; l && *l; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL) {
        int id; double cx, cy, w, h;
        if (sscanf(l, "z %d %lf %lf %lf %lf", &id, &cx, &cy, &w, &h) != 5) continue;
        int fora = cx - w / 2 < -2 || cy - h / 2 < -2 || cx + w / 2 > tt_W + 2 || cy + h / 2 > tt_H + 2;
        if (id == 90) continue;
        if (w < 44 || h < 44 || fora) { ruins++; size_t k = strlen(det); snprintf(det + k, n - k, " z%d(%.0fx%.0f%s)", id, w, h, fora ? " fora" : ""); }
    }
    return ruins;
}
static int estado_tem(const char *s) { tt_est_le_bruto(); return tt_est_buf && strstr(tt_est_buf, s) != NULL; }

static void roda(void) {
    char det[600];
    app = abre(NULL, NULL);
    H0 = tt_est_int("H");
    tt_passo("Q1", "abre na aba Texto, sem código", !strcmp(tt_est("modo"), "texto") && tt_est_int("qr_largura") == 0, "modo=%s", tt_est("modo"));
    tt_calibra(tt_W / 2, tt_H - 30);
    tt_est_le(); int r = alvos_pequenos(det, sizeof det);
    tt_passo("Q2", "alvos de toque ≥ 44 px e dentro da tela", r == 0, "%s", det);
    toca(4); tt_espera("foco", "1", 1500);
    tt_passo("Q3", "tocar no campo dá o foco e abre o teclado", tt_est_int("foco") && tt_est_int("teclado"), "foco=%s teclado=%s", tt_est("foco"), tt_est("teclado"));
    tt_digita("Olá, Brisa! ção"); tt_est_le();
    tt_passo("Q4", "digita com acento e o código acompanha", !strcmp(tt_est("qr_texto"), "Olá, Brisa! ção"), "qr_texto=«%s»", tt_est("qr_texto"));
    tt_digita("\n");   /* fecha o teclado: o código fica grande */
    tt_ms(800);
    confere("Q5", "código certo: mesmos módulos da libqrencode e os pixels da tela batem", "Olá, Brisa! ção");
    tt_png("texto");
    toca(5); tt_est_le();
    tt_passo("Q6", "✕ limpa o texto e o código", tt_est("texto")[0] == 0 && tt_est_int("qr_largura") == 0, "texto=«%s»", tt_est("texto"));
    /* colar (Shift+Insert, como a tecla Colar do teclado) */
    toca(4); tt_espera("foco", "1", 1500);
    pid_t cp = tt_serve_clip_bg("colado do celular", 3000); tt_ms(300);
    tt_tecla_ks(XK_Insert, 1); waitpid(cp, NULL, 0); tt_est_le();
    tt_passo("Q7", "Colar no campo", !strcmp(tt_est("texto"), "colado do celular"), "texto=«%s»", tt_est("texto"));
    tt_digita("\n");
    /* link */
    toca(2); tt_espera("modo", "link", 1500); toca(4); tt_espera("foco", "1", 1500);
    tt_digita("brisa.app/ajuda?a=1"); tt_digita("\n"); tt_ms(800); tt_est_le();
    tt_passo("Q8", "Link sem http ganha https://", !strcmp(tt_est("qr_texto"), "https://brisa.app/ajuda?a=1"), "qr_texto=«%s»", tt_est("qr_texto"));
    confere("Q9", "código do link confere (módulos e pixels)", "https://brisa.app/ajuda?a=1");
    /* ampliar */
    toca(6); tt_espera("amplo", "1", 1500); tt_ms(400);
    confere("Q10", "tocar no código amplia (tela toda) e ele continua certo", "https://brisa.app/ajuda?a=1");
    double as = 0; double alvo = 0.85 * (tt_W < tt_H ? tt_W : tt_H) - 60;
    for (int i = 0; i < 25; i++) { tt_est_le(); sscanf(tt_est("qr_area"), "%*f %*f %lf", &as); if (as >= alvo) break; tt_ms(200); }   /* o teclado fechando: a janela cresce depois (tablet) */
    tt_png("ampliado");
    toca(8); tt_espera("amplo", "0", 1500);
    tt_passo("Q11", "ampliado usa a tela (lado ≥ 85% do menor lado) e o toque volta", as >= 0.85 * (tt_W < tt_H ? tt_W : tt_H) - 60 && tt_est_int("amplo") == 0, "lado=%.0f", as);
    /* Wi-Fi */
    toca(3); tt_espera("modo", "wifi", 1500); tt_est_le();
    /* 24/12: no tablet o teclado (dock) às vezes ainda está saindo e a janela fica baixa: a lista encolhe e Q13–Q18 caíam */
    /* O "teclado esconder" é ignorado nos 3 s depois de abrir (script teclado): o Enter logo depois de digitar um texto curto
       deixa o teclado na tela com o app achando que fechou (conhecido). Sem isso, fecha pelo próprio script. */
    int fechou_teclado = 0;
    for (int i = 0; i < 40 && tt_est_int("H") < H0 - 4; i++) {
        if (i == 12) { tt_roda_limpo("DISPLAY=:0 teclado fechar >/dev/null 2>&1"); fechou_teclado = 1; }
        tt_ms(150); tt_est_le();
    }
    if (fechou_teclado) tt_anota("nota: o teclado continuava na tela depois do Enter (janela %s px de altura); fechado com \"teclado fechar\"\n", tt_est("H"));
    tt_passo("Q12", "Wi-Fi lista as redes salvas", tt_est_int("redes") == 3 && strstr(tt_est_buf, "rede 0 Casa;teste") && strstr(tt_est_buf, "rede 2 Escritório"), "redes=%s", tt_est("redes"));
    r = alvos_pequenos(det, sizeof det);
    tt_passo("Q13", "Wi-Fi: alvos ≥ 44 px", r == 0, "janela %sx%s (sem teclado: %d)%s", tt_est("W"), tt_est("H"), H0, det);
    /* a partir da 2ª rede: o "soluço" do gesto aperta 40 px acima do item, e acima da 1ª rede estão as abas (Texto) */
    tt_passo_fantasma("Q13b", "uma rede", 100, 116, "rede", "-1", sai_wifi, 1);   /* 23/12 (NO6): est_toque_eh_clique */
    /* Q13c (24/12): as abas também. O "soluço" sobre a 1ª rede apertava a aba Texto logo acima e trocava o modo */
    { int ax, ay; tt_est_le();
      if (!tt_zona(1, &ax, &ay)) tt_pula("Q13c", "rolar/segurar sobre as abas não troca o modo", "sem a zona da aba Texto");
      else {
          /* lado, diagonal e segurar como no tt_gestos_fantasma; o "soluço" dele aperta 40 px ACIMA do alvo, que aqui já é a
             barra do sistema (fora da janela: a barra segura o ponteiro e o gesto seguinte se perdia no tablet) */
          static const char *nm[] = {"lado 60 px", "diagonal 14 px", "segurar 600 ms"}; int n = 0; det[0] = 0;
          for (int k = 0; k < 3; k++) {
              if (k == 0) tt_desliza(ax - 30, ay, 60, 0, 200); else if (k == 1) tt_desliza(ax, ay, 10, 10, 160); else tt_segura(ax, ay, 600);
              int a = modo_mudou(); n += a; size_t l = strlen(det); snprintf(det + l, sizeof det - l, "%s%s: %s", l ? "; " : "", nm[k], a ? "TROCOU" : "não trocou");
          }
          tt_ms(500);
          tt_baixa(ax, ay + 90); tt_ms(40);   /* rolagem na lista que termina perto das abas + aperto curto na aba */
          for (int i = 1; i <= 5; i++) { tt_move(ax, ay + 90 - 10 * i); tt_ms(20); }
          tt_sobe(); tt_ms(60); tt_baixa(ax, ay); tt_ms(80); tt_sobe();
          int s2 = modo_mudou();
          toca(2); tt_ms(500); tt_est_le(); int link = !strcmp(tt_est("modo"), "link");
          toca(3); tt_espera("modo", "wifi", 1500);
          tt_passo("Q13c", "rolar/segurar sobre as abas não troca o modo; toque curto troca", n == 0 && s2 == 0 && link,
                   "janela %sx%s; aba em (%d,%d): %s; rolagem + aperto na aba: %s; toque curto em Link: %s", tt_est("W"), tt_est("H"), ax, ay, det, s2 ? "TROCOU" : "não trocou", link ? "trocou" : "NÃO trocou");
      } }
    toca(100); tt_espera("rede", "0", 1500); tt_ms(500);
    char esperado[300]; snprintf(esperado, sizeof esperado, "WIFI:T:WPA;S:Casa\\;teste;P:%s;;", SENHA_ESC);
    confere("Q14", "rede com senha: código WIFI:T:WPA (com ; escapado) confere", esperado);
    tt_png("wifi");
    tt_passo("Q15", "a senha não aparece no estado do app (nem no texto do código)", !estado_tem(SENHA_CASA) && tt_est_int("senha_len") == (int)strlen(SENHA_CASA), "senha_len=%s", tt_est("senha_len"));
    toca(7); tt_espera("olho", "1", 1500); tt_png("wifi-olho"); int o1 = tt_est_int("olho"); toca(7); tt_espera("olho", "0", 1500);
    tt_passo("Q16", "olho mostra e esconde a senha", o1 == 1 && tt_est_int("olho") == 0, "olho %d → %s", o1, tt_est("olho"));
    toca(101); tt_espera("rede", "1", 1500); tt_ms(400);
    confere("Q17", "rede aberta: código WIFI:T:nopass confere", "WIFI:T:nopass;S:Aberta;;");
    toca(102); tt_espera("rede", "2", 1500); tt_ms(400);
    snprintf(esperado, sizeof esperado, "WIFI:T:WPA;S:Escritório;P:%s;;", PSK_HEX);
    confere("Q18", "rede salva só com a chave derivada: código leva a chave (64 hex)", esperado);
    /* 🔑 do Senhas (0.2): "senhas escolher" de mentira devolve a resposta do arquivo */
    resposta("outra senha qualquer"); int kx, ky; tt_est_le(); int tem_chave = tt_zona(10, &kx, &ky);
    if (tem_chave) { toca(10); tt_ms(900); tt_est_le(); }
    tt_passo("Q18b", "🔑 aparece na rede só com a chave; senha do cofre que não confere avisa e mantém a chave", tem_chave && tt_est_int("senha_cofre") == 0 && tt_est("aviso_chave")[0] && tt_est_int("senha_len") == 64,
             "chave=%d senha_cofre=%s aviso=«%s» senha_len=%s", tem_chave, tt_est("senha_cofre"), tt_est("aviso_chave"), tt_est("senha_len"));
    resposta(SENHA_ESCR); if (toca(10)) { tt_ms(900); tt_est_le(); }
    snprintf(esperado, sizeof esperado, "WIFI:T:WPA;S:Escritório;P:%s;;", SENHA_ESCR);
    int sc = tt_est_int("senha_cofre"), z2 = 0; { int a, b; z2 = tt_zona(10, &a, &b); }
    tt_passo("Q18c", "senha do cofre que confere (PBKDF2) vira a senha original; a 🔑 some", sc == 1 && !tt_est("aviso_chave")[0] && !z2 && tt_est_int("senha_len") == (int)strlen(SENHA_ESCR), "senha_cofre=%d chave=%d", sc, z2);
    confere("Q18d", "QR com a senha original (o iPhone também lê)", esperado);
    unlink(RESPOSTA);
    /* nada gravado de novo */
    struct stat st; int novos = 0; DIR *dd = opendir(tt_dir); struct dirent *e;
    while (dd && (e = readdir(dd))) { if (e->d_name[0] == '.' || !strcmp(e->d_name, "estado") || !strcmp(e->d_name, "wpa.conf") || !strcmp(e->d_name, "inicio") || !strcmp(e->d_name, "senha.pat") || !strcmp(e->d_name, "bin") || strstr(e->d_name, ".png")) continue; novos++; }
    if (dd) closedir(dd);
    { FILE *pf = fopen("/tmp/qr-teste/senha.pat", "w"); if (pf) { fprintf(pf, "%s\n", SENHA_CASA); fclose(pf); } }   /* -f: a senha não vai no argv */
    /* só os arquivos mudados desde o início do teste (< 1 MB, sem atravessar montagens): o grep -r varria GBs de jogos em /root (22/12) */
    tt_roda_limpo("find /root /mnt/sd /etc /var /tmp -xdev -type f -size -1024k -newer /tmp/qr-teste/inicio 2>/dev/null | grep -v '^/tmp/qr-teste/' | "
                  "while read -r f; do grep -qsF -f /tmp/qr-teste/senha.pat \"$f\" && echo \"$f\"; done > /tmp/qr-teste/achou.txt; true");
    char *ac = tt_le_arq("/tmp/qr-teste/achou.txt");
    tt_passo("Q19", "nada é gravado (senha não aparece em /root, /mnt/sd, /etc, /var)", ac && !ac[0] && novos == 0 && stat(WPA, &st) == 0, "achado: %s; arquivos novos %d", ac ? ac : "?", novos);
    free(ac);
    /* texto longo */
    toca(1); tt_espera("modo", "texto", 1500); toca(5); toca(4); tt_espera("foco", "1", 1500);
    char longo[260]; for (int i = 0; i < 240; i++) longo[i] = 'a' + i % 26; longo[240] = 0;
    pid_t cp2 = tt_serve_clip_bg(longo, 3000); tt_ms(300); tt_tecla_ks(XK_Insert, 1); waitpid(cp2, NULL, 0); tt_digita("\n"); tt_ms(800);
    confere("Q20", "texto de 240 letras: código maior, ainda certo na tela", longo);
    tt_png("longo");
    /* repouso */
    tt_ms(1500);
    long c1 = tt_cpu_ticks(app), f1 = tt_forks(); tt_ms(10000); long c2 = tt_cpu_ticks(app), f2 = tt_forks(), rss = tt_rss_kb(app);
    tt_passo("Q21", "repouso: CPU ~0 em 10 s, RAM baixa", c2 - c1 <= 2 && rss > 0 && rss < 14000, "CPU %ld tiques, RSS %ld KB, forks do sistema +%ld", c2 - c1, rss, f2 - f1);
    /* instância única */
    Window ws[8]; int nw0 = tt_janelas_classe("qr", ws, 8);
    char *argv[] = {BIN, NULL}; pid_t p2 = tt_lanca(argv, NULL); int saiu = 0;
    for (int i = 0; i < 60 && !saiu; i++) { if (waitpid(p2, NULL, WNOHANG) == p2) saiu = 1; else tt_ms(50); }
    if (!saiu) tt_encerra(p2);
    int nw1 = tt_janelas_classe("qr", ws, 8);
    tt_passo("Q22", "abrir de novo não cria 2ª janela", saiu && nw0 == 1 && nw1 == 1, "saiu=%d janelas %d → %d", saiu, nw0, nw1);
    int ms = tt_encerra(app); app = 0;
    tt_passo("Q23", "SIGTERM fecha na hora", ms >= 0 && ms < 1000, "%d ms", ms);
    /* com argumento: abre já com o código */
    app = abre(NULL, "https://exemplo.com/x"); tt_ms(300); tt_est_le();
    tt_passo("Q24", "qr <link> abre já na aba Link com o código", !strcmp(tt_est("modo"), "link") && !strcmp(tt_est("qr_texto"), "https://exemplo.com/x"), "modo=%s qr=«%s»", tt_est("modo"), tt_est("qr_texto"));
    tt_encerra(app); app = 0;
    app = abre("en", NULL);
    Window wn[4]; char *nome = NULL;
    if (tt_janelas_classe("qr", wn, 4)) XFetchName(tt_d, wn[0], &nome);
    tt_passo("Q25", "idioma en: título \"QR code\"", nome && !strcmp(nome, "QR code"), "título=«%s»", nome ? nome : "");
    if (nome) XFree(nome);
    tt_encerra(app); app = 0;
}
static void retrato(void) {
    if (getenv("RETRATO") && !strcmp(getenv("RETRATO"), "0")) { tt_pula("R1", "retrato", "RETRATO=0"); return; }
    if (tt_W < tt_H) { tt_pula("R1", "retrato (giro)", "a tela já está em retrato: a rodada inteira acima já foi em retrato"); return; }
    if (access("/usr/bin/gira-tela", X_OK)) { tt_pula("R1", "retrato", "sem gira-tela"); return; }
    char antes[32] = "normal"; { tt_roda_limpo("gira-tela atual > /tmp/gira-tela-atual 2>/dev/null"); FILE *p = fopen("/tmp/gira-tela-atual", "r"); if (p) { if (fgets(antes, sizeof antes, p)) antes[strcspn(antes, "\n")] = 0; fclose(p); } }
    tt_roda_limpo("gira-tela direita >/dev/null 2>&1"); tt_ms(4000);
    { XWindowAttributes a; XGetWindowAttributes(tt_d, tt_raiz, &a); tt_W = a.width; tt_H = a.height; }
    tt_fim_toque(); if (!getenv("TOQUE")) tt_cria_uinput();
    app = abre(NULL, "Retrato"); char det[400]; int r = alvos_pequenos(det, sizeof det);
    tt_passo("R1", "retrato: abre e os alvos cabem (≥ 44 px)", tt_W < tt_H && r == 0, "tela %dx%d%s", tt_W, tt_H, det);
    confere("R2", "retrato: código certo na tela", "Retrato");
    tt_png("retrato");
    tt_encerra(app); app = 0;
    char c[80]; snprintf(c, sizeof c, "gira-tela %s >/dev/null 2>&1", antes); tt_roda_limpo(c); tt_ms(3000);
}
static void ao_sair(int s) { (void)s; if (app > 0) tt_encerra(app); tt_fim_toque(); _exit(2); }
int main(void) {
    if (!tt_inicia("qr")) return 1;
    { FILE *pf = fopen("/tmp/qr-teste/inicio", "w"); if (pf) fclose(pf); sleep(1); }   /* marca do início (find -newer) */
    { srand(time(NULL) ^ getpid()); int n = 10000 + rand() % 90000; snprintf(SENHA_CASA, sizeof SENHA_CASA, "minha senha;%d", n); snprintf(SENHA_ESC, sizeof SENHA_ESC, "minha senha\\;%d", n); }
    snprintf(BIN, sizeof BIN, "%s", getenv("QR_BIN") ? getenv("QR_BIN") : "qr");
    snprintf(WPA, sizeof WPA, "%s/wpa.conf", tt_dir);
    { unsigned char k[32]; PKCS5_PBKDF2_HMAC_SHA1(SENHA_ESCR, (int)strlen(SENHA_ESCR), (const unsigned char *)"Escritório", (int)strlen("Escritório"), 4096, 32, k);
      for (int i = 0; i < 32; i++) snprintf(PSK_HEX + 2 * i, 3, "%02x", k[i]); }
    snprintf(STUB_DIR, sizeof STUB_DIR, "%s/bin", tt_dir); mkdir(STUB_DIR, 0755); snprintf(RESPOSTA, sizeof RESPOSTA, "%s/resposta", tt_dir);
    { char sp[400]; snprintf(sp, sizeof sp, "%s/senhas", STUB_DIR); FILE *sf = fopen(sp, "w");
      if (sf) { fprintf(sf, "#!/bin/sh\n[ \"$1\" = escolher ] && [ -f %s ] && exec cat %s\nexit 1\n", RESPOSTA, RESPOSTA); fclose(sf); chmod(sp, 0755); } }
    FILE *f = fopen(WPA, "w");
    if (f) { fprintf(f, "ctrl_interface=/var/run/wpa_supplicant\nnetwork={\n\tssid=\"Casa;teste\"\n\tpsk=\"%s\"\n\tpriority=2\n}\n"
                        "network={\n\tssid=\"Aberta\"\n\tkey_mgmt=NONE\n}\nnetwork={\n\tssid=%s\n\tpsk=%s\n}\n",
                        SENHA_CASA, "457363726974c3b372696f", PSK_HEX); fclose(f); chmod(WPA, 0600); }
    signal(SIGINT, ao_sair); signal(SIGTERM, ao_sair); signal(SIGHUP, ao_sair);
    Window ja[4];
    if (tt_janelas_classe("qr", ja, 4)) { tt_anota("ERRO: o QR já está aberto; feche antes do teste.\n"); return 1; }
    roda();
    if (app > 0) tt_encerra(app);
    retrato();
    unlink(WPA);
    return tt_resumo();
}
