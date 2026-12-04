//! Native synthetic-only development application.
//! No customer data import, key or trust provisioning. Real-data controls
//! stay disabled until the cryptographic and producer parity gates pass.
use eframe::egui::{self, Color32, RichText, Frame, Margin, Stroke};
use egressio_evidence::{demo_reconciliation::{self, DemoResult}, demo_reports::{self, Durability, Format}};
use std::{ffi::{OsStr,OsString},path::Path, sync::{Arc, atomic::{AtomicBool,AtomicU64,Ordering},mpsc}, time::Duration};

const MIDNIGHT:Color32=Color32::from_rgb(19,15,40);
const IRIS:Color32=Color32::from_rgb(169,139,255);

#[derive(Clone,Copy,PartialEq,Eq)]
enum Page { Keys, Reconcile, Results }
#[derive(Clone,Copy,PartialEq,Eq)]
enum Language { Fr, En }
#[derive(Clone,Copy,PartialEq,Eq)]
enum Filter { All, Forwarded, Observed, Uncertain }

fn has_flag(args:&[OsString],flag:&str)->bool{
    args.iter().any(|a|a.as_os_str()==OsStr::new(flag))
}

// Select the actual egui theme, rather than editing whichever style was
// active before the first native input frame. System-theme events cannot
// override the explicit application preference.
fn apply_palette(ctx:&egui::Context,dark:bool){
    let theme=if dark{egui::Theme::Dark}else{egui::Theme::Light};
    let mut v=if dark{egui::Visuals::dark()}else{egui::Visuals::light()};
    v.panel_fill=if dark{MIDNIGHT}else{Color32::from_rgb(246,245,250)};
    v.window_fill=if dark{Color32::from_rgb(29,24,53)}else{Color32::WHITE};
    v.selection.bg_fill=if dark{IRIS}else{Color32::from_rgb(93,61,214)};
    v.override_text_color=Some(if dark{Color32::from_rgb(237,233,255)}else{MIDNIGHT});
    let mut style=(*ctx.style_of(theme)).clone();
    style.visuals=v;
    style.spacing.item_spacing=egui::vec2(12.,10.);
    style.spacing.button_padding=egui::vec2(14.,8.);
    ctx.set_style_of(theme,style);
    ctx.set_theme(theme);
}

fn absolute_export_path(path:&str)->bool{
    Path::new(path).is_absolute()
}

struct Work {
    cancel:Arc<AtomicBool>,
    progress:Arc<AtomicU64>,
    receiver:mpsc::Receiver<Result<DemoResult,demo_reconciliation::Error>>,
}
impl Drop for Work {fn drop(&mut self){self.cancel.store(true,Ordering::Relaxed);}}

struct App {
    language:Language,
    page:Page,
    dark:bool,
    work:Option<Work>,
    result:Option<DemoResult>,
    filter:Filter,
    notice:Option<&'static str>,
    export_path:String,
    format:Format,
    export_status:Option<String>,
}
impl App {
    fn new(cc:&eframe::CreationContext<'_>)->Self{
        let args:Vec<_>=std::env::args_os().skip(1).collect();
        let dark=has_flag(&args,"--dark");
        let language=if has_flag(&args,"--en"){Language::En}else{Language::Fr};
        let page=if has_flag(&args,"--reconcile")||has_flag(&args,"--results"){Page::Reconcile}else{Page::Keys};
        let mut app=Self{language,page,dark,work:None,result:None,filter:Filter::All,notice:None,
            export_path:String::new(),format:Format::Pdf,export_status:None};
        app.apply_theme(&cc.egui_ctx);
        if has_flag(&args,"--results"){app.start();}
        app
    }
    fn tr(&self,fr:&'static str,en:&'static str)->&'static str {
        if self.language==Language::Fr{fr}else{en}
    }
    fn apply_theme(&self,ctx:&egui::Context){
        apply_palette(ctx,self.dark);
    }
    fn card(&self)->Frame{
        Frame::new().fill(if self.dark{Color32::from_rgb(29,24,53)}else{Color32::WHITE})
            .stroke(Stroke::new(1.0_f32,if self.dark{Color32::from_rgb(68,59,96)}else{Color32::from_rgb(221,217,233)}))
            .corner_radius(12).inner_margin(Margin::same(18))
    }
    fn action(&self,ui:&mut egui::Ui,text:&str,enabled:bool)->bool{
        let (bg,fg)=if self.dark{(IRIS,MIDNIGHT)}else{(Color32::from_rgb(93,61,214),Color32::WHITE)};
        ui.add_enabled(enabled,egui::Button::new(RichText::new(text).color(fg)).fill(bg)).clicked()
    }
    fn start(&mut self){
        if self.work.is_some(){return;}
        self.result=None;self.notice=None;self.export_status=None;self.filter=Filter::All;
        let cancel=Arc::new(AtomicBool::new(false));
        let progress=Arc::new(AtomicU64::new(0));
        let (tx,rx)=mpsc::channel();
        let c=cancel.clone();let p=progress.clone();
        let spawned=std::thread::Builder::new().name("synthetic-reconcile".into()).spawn(move||{
            let result=demo_reconciliation::run_demo(||c.load(Ordering::Relaxed),|n|p.store(n,Ordering::Relaxed));
            let _=tx.send(result);
        });
        if spawned.is_ok(){self.work=Some(Work{cancel,progress,receiver:rx});}
        else {self.notice=Some("worker");}
    }
    fn poll(&mut self){
        let Some(work)=self.work.as_ref()else{return};
        match work.receiver.try_recv(){
            Ok(result)=>{
                let cancelled=work.cancel.load(Ordering::Relaxed);
                self.work=None;
                match result{
                    Ok(r) if !cancelled=>{self.result=Some(r);self.page=Page::Results;}
                    _=>{self.notice=Some(if cancelled{"cancelled"}else{"failed"});}
                }
            }
            Err(mpsc::TryRecvError::Disconnected)=>{self.work=None;self.notice=Some("worker");}
            Err(mpsc::TryRecvError::Empty)=>()
        }
    }
    fn heading(&self,ui:&mut egui::Ui,title:&str,sub:&str){
        ui.heading(RichText::new(title).size(28.).strong());
        ui.label(sub);
        ui.add_space(6.);
    }
    fn sidebar(&mut self,ctx:&egui::Context){
        egui::SidePanel::left("nav").exact_width(232.).resizable(false)
            .frame(Frame::new().fill(MIDNIGHT).inner_margin(Margin::same(20))).show(ctx,|ui|{
            ui.label(RichText::new("egressio.").size(30.).strong().color(Color32::WHITE));
            ui.label(RichText::new("EVIDENCE INSPECTOR").size(11.).strong().color(IRIS));
            ui.add_space(20.);
            for (p,name) in [(Page::Keys,self.tr("01   Mes clés","01   My keys")),
                (Page::Reconcile,self.tr("02   Réconciliation","02   Reconciliation")),
                (Page::Results,self.tr("03   Résultats","03   Results"))]{
                let b=egui::Button::new(RichText::new(name).color(Color32::from_rgb(237,233,255)))
                    .fill(if self.page==p{Color32::from_rgb(51,40,86)}else{MIDNIGHT})
                    .min_size(egui::vec2(ui.available_width(),40.));
                if ui.add_enabled(self.work.is_none()&&(p!=Page::Results||self.result.is_some()),b).clicked(){self.page=p;}
            }
            ui.with_layout(egui::Layout::bottom_up(egui::Align::Min),|ui|{
                ui.label(RichText::new("Development · 0.1").small().color(IRIS));
                ui.label(RichText::new(self.tr("Données synthétiques uniquement","Synthetic data only")).color(IRIS));
            });
        });
    }
    fn keys(&mut self,ui:&mut egui::Ui){
        self.heading(ui,self.tr("Mes clés","My keys"),self.tr("Configuration du destinataire des preuves","Configure the evidence recipient"));
        self.card().show(ui,|ui|{
            ui.set_min_width(ui.available_width());
            ui.heading(self.tr("01  Paire de clés","01  Recipient key pair"));
            ui.label(self.tr("La génération et l'import de clés réelles sont bloqués jusqu'à qualification du profil cryptographique.",
                "Real key generation and import are disabled until crypto-profile qualification."));
            ui.add_enabled(false,egui::Button::new(self.tr("Générer une clé","Generate key")));
        });
        self.card().show(ui,|ui|{
            ui.set_min_width(ui.available_width());
            ui.heading(self.tr("02  Preuve de possession","02  Proof of possession"));
            ui.label(self.tr("L'activation du destinataire exige le challenge authentifié de la console.",
                "Recipient activation requires the authenticated console challenge."));
            ui.add_enabled(false,egui::Button::new(self.tr("Importer le challenge","Import challenge")));
        });
        if self.action(ui,self.tr("Ouvrir la démonstration de réconciliation","Open reconciliation demo"),true){self.page=Page::Reconcile;}
    }
    fn reconcile(&mut self,ui:&mut egui::Ui){
        self.heading(ui,self.tr("Réconciliation","Reconciliation"),self.tr("Exécutez le moteur exact sur un jeu de données embarqué.",
            "Run the exact matching engine on a bundled dataset."));
        self.card().show(ui,|ui|{
            ui.set_min_width(ui.available_width());
            ui.heading(self.tr("01  Dossier de preuves","01  Evidence"));
            ui.label(self.tr("Exemple synthétique — aucune preuve client authentifiée.","Synthetic example — no authenticated customer evidence."));
            ui.add_enabled(false,egui::Button::new(self.tr("Importer un dossier réel","Import real bundle")));
        });
        self.card().show(ui,|ui|{
            ui.set_min_width(ui.available_width());
            ui.heading(self.tr("02  Export de la base","02  Database export"));
            ui.label(self.tr("6 lignes fictives. Aucun fichier CSV externe n'est lu.","6 fictional rows. No external CSV is read."));
            egui::Grid::new("columns").num_columns(2).show(ui,|ui|{
                for (column,label) in [("email / email2",self.tr("Email","Email")),("phone",self.tr("Téléphone","Phone")),
                    ("iban","IBAN"),("card",self.tr("Carte bancaire","Payment card"))]{
                    ui.monospace(column);ui.label(label);ui.end_row();
                }
            });
            ui.label(self.tr(
                "Téléphone : pour les futurs imports avec le profil pii-v1, utilisez le même format que sur le site. Les séparateurs pris en charge seront ignorés, mais 06…, +33 6… et 0033 6… resteront distincts.",
                "Phone: for future imports using the pii-v1 profile, use the same number format as on the site. Supported separators will be ignored, but 06…, +33 6… and 0033 6… will remain distinct.",
            ));
            ui.label(self.tr("Le profil PII du proxy n'est pas encore intégré. L'exemple ne reproduit pas ses empreintes.",
                "The shared proxy PII profile is not integrated. Demo fingerprints are not proxy-compatible."));
        });
        if let Some(work)=&self.work{
            let p=work.progress.load(Ordering::Relaxed) as f32/demo_reconciliation::DEMO_ROWS as f32;
            ui.add(egui::ProgressBar::new(p).show_percentage());
            if ui.button(self.tr("Annuler","Cancel")).clicked(){work.cancel.store(true,Ordering::Relaxed);}
        }else if self.action(ui,self.tr("Lancer le rapprochement synthétique","Run synthetic reconciliation"),true){self.start();}
        if let Some(n)=self.notice{
            ui.label(match n{"cancelled"=>self.tr("Annulé. Aucun résultat conservé.","Cancelled. No result retained."),
                _=>self.tr("Échec du traitement. Aucun résultat conservé.","Processing failed. No result retained.")});
        }
    }
    fn results(&mut self,ui:&mut egui::Ui){
        self.heading(ui,self.tr("Résultats de l'analyse","Analysis results"),self.tr("Calcul réel sur un jeu fictif — aucune conclusion sur une fuite réelle.",
            "Actual computation on a fictional dataset — no conclusion about a real breach."));
        let Some(result)=self.result.take()else{return};
        ui.columns(3,|cols|{
            self.card().show(&mut cols[0],|ui|{ui.label(self.tr("Lignes analysées","Rows scanned"));ui.label(RichText::new(result.rows().to_string()).size(30.).strong());});
            self.card().show(&mut cols[1],|ui|{ui.label(self.tr("Lignes rapprochées","Matched rows"));ui.label(RichText::new(result.matched_rows().to_string()).size(30.).strong());});
            self.card().show(&mut cols[2],|ui|{ui.label(self.tr("Transmission","Forwarded"));ui.label(RichText::new(result.forwarded_rows().to_string()).size(30.).strong());});
        });
        ui.label(self.tr("Une absence de correspondance ne prouve pas une absence d'exposition. Une ligne n'est pas une personne.",
            "No match does not establish absence of exposure. A row is not a person."));
        self.card().show(ui,|ui|{
            ui.set_min_width(ui.available_width());
            ui.heading(self.tr("Lignes correspondantes","Matched rows"));
            ui.horizontal_wrapped(|ui|{
                for (f,l) in [(Filter::All,self.tr("Tous","All")),(Filter::Forwarded,self.tr("Transmis","Forwarded")),
                    (Filter::Observed,self.tr("Observé","Observed")),(Filter::Uncertain,self.tr("Incertain","Uncertain"))]{
                    if ui.selectable_label(self.filter==f,l).clicked(){self.filter=f;}
                }
            });
            egui::Grid::new("matches").striped(true).num_columns(4).show(ui,|ui|{
                ui.strong(self.tr("Ligne","Row"));ui.strong(self.tr("Champ","Field"));ui.strong(self.tr("Type","Kind"));ui.strong(self.tr("Statut principal","Primary outcome"));ui.end_row();
                for record in result.records(){
                    for field in &record.fields{
                        let primary=field.outcomes.primary();
                        if !matches!((self.filter,primary),(Filter::All,_)|(Filter::Forwarded,"forwarded")|(Filter::Observed,"observed_only")|(Filter::Uncertain,"uncertain")){continue;}
                        ui.monospace(record.row.to_string());ui.label(field.column.to_string());ui.label(field.kind.label());
                        ui.label(match primary{"forwarded"=>self.tr("Transmis","Forwarded"),"observed_only"=>self.tr("Observé seul","Observed only"),_=>self.tr("Incertain","Uncertain")});ui.end_row();
                    }
                }
            });
        });
        self.card().show(ui,|ui|{
            ui.set_min_width(ui.available_width());
            ui.heading(self.tr("Rapports locaux","Local reports"));
            ui.label(self.tr("Exports de démonstration uniquement. Aucun identifiant client ni valeur brute.","Demo exports only. No customer ID or raw value."));
            ui.horizontal(|ui|{
                for f in [Format::Pdf,Format::Json,Format::Csv]{if ui.selectable_label(self.format==f,f.extension().to_uppercase()).clicked(){self.format=f;self.export_status=None;}}
            });
            ui.label(self.tr("Chemin absolu d'un nouveau fichier (dossier privé existant)","Absolute path to a new file (existing private directory)"));
            if ui.text_edit_singleline(&mut self.export_path).changed(){self.export_status=None;}
            let absolute=absolute_export_path(&self.export_path);
            if !absolute{
                ui.label(self.tr("Indiquez un chemin absolu ; le dossier courant n'est pas utilisé.",
                    "Enter an absolute path; the current directory is not used."));
            }
            if self.action(ui,self.tr("Exporter localement","Export locally"),absolute){
                self.export_status=Some(match demo_reports::write_new(&result,self.format,Path::new(&self.export_path)){
                    Ok(Durability::FileAndDirectory)=>self.tr("Rapport synthétique enregistré et synchronisé.","Synthetic report saved and synchronized.").to_owned(),
                    Ok(Durability::FileOnly)=>self.tr("Rapport enregistré. Fichier synchronisé ; durabilité du répertoire après coupure non confirmée.",
                        "Report saved. File synchronized; directory-entry crash durability unconfirmed.").to_owned(),
                    Err(e @ (demo_reports::Error::PublishedCleanupFailed
                        | demo_reports::Error::PublishedDirectorySyncFailed(..)
                        | demo_reports::Error::PublishedCleanupAndSyncFailed(..)))=>format!("{}: {e}",
                            self.tr("Publication effectuée, mais finalisation incomplète. Le fichier cible peut déjà exister.",
                                "Published, but finalization incomplete. The destination may already exist.")),
                    Err(e)=>format!("{}: {e}",self.tr("Échec de l'export","Export failed"))
                });
            }
            if let Some(status)=&self.export_status{ui.label(status);}
        });
        if self.action(ui,self.tr("Nouvelle analyse","New analysis"),true){
            self.export_path.clear();self.export_status=None;self.page=Page::Reconcile;
        }else{self.result=Some(result);}
    }
}
impl eframe::App for App{
    fn update(&mut self,ctx:&egui::Context,_:&mut eframe::Frame){
        self.poll();
        if self.work.is_some(){ctx.request_repaint_after(Duration::from_millis(30));}
        self.sidebar(ctx);
        egui::TopBottomPanel::top("top").show(ctx,|ui|{
            ui.horizontal(|ui|{
                ui.label(RichText::new(self.tr("DÉMONSTRATION • Aucune preuve réelle","DEMO • No real evidence")).strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),|ui|{
                    if ui.button(if self.dark{"Light"}else{"Dark"}).clicked(){self.dark=!self.dark;self.apply_theme(ctx);}
                    if ui.button(if self.language==Language::Fr{"EN"}else{"FR"}).clicked(){self.language=if self.language==Language::Fr{Language::En}else{Language::Fr};}
                });
            });
        });
        egui::CentralPanel::default().show(ctx,|ui|{
            egui::ScrollArea::vertical().show(ui,|ui|{
                ui.add_space(12.);
                match self.page{Page::Keys=>self.keys(ui),Page::Reconcile=>self.reconcile(ui),Page::Results=>self.results(ui)}
            });
        });
    }
}
fn main()->eframe::Result{
    let options=eframe::NativeOptions{viewport:egui::ViewportBuilder::default().with_inner_size([1180.,850.]).with_min_inner_size([960.,620.]),..Default::default()};
    eframe::run_native("Egressio Evidence Inspector — synthetic demo",options,Box::new(|cc|Ok(Box::new(App::new(cc)))))
}


#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn explicit_palette_survives_first_frame_and_system_theme_changes(){
        for dark in [false,true]{
            let ctx=egui::Context::default();
            apply_palette(&ctx,dark);
            let expected_theme=if dark{egui::Theme::Dark}else{egui::Theme::Light};
            let expected_fill=if dark{MIDNIGHT}else{Color32::from_rgb(246,245,250)};
            let opposite=if dark{egui::Theme::Light}else{egui::Theme::Dark};
            // Simulate the native system theme arriving after app creation,
            // then changing twice, including to the opposite preference.
            for system in [opposite,expected_theme,opposite]{
                let _=ctx.run(egui::RawInput{system_theme:Some(system),..Default::default()},|ctx|{
                    assert_eq!(ctx.theme(),expected_theme);
                    assert_eq!(ctx.style().visuals.panel_fill,expected_fill);
                    assert_eq!(ctx.style().visuals.dark_mode,dark);
                });
            }
            apply_palette(&ctx,!dark);
            let _=ctx.run(egui::RawInput{system_theme:Some(expected_theme),..Default::default()},|ctx|{
                assert_eq!(ctx.theme(),opposite);
                assert_eq!(ctx.style().visuals.dark_mode,!dark);
                assert_eq!(ctx.style().visuals.panel_fill,if dark{Color32::from_rgb(246,245,250)}else{MIDNIGHT});
            });
        }
    }
    #[test]
    fn export_requires_absolute_path(){
        for path in ["","report.pdf","./report.pdf","../report.pdf"]{
            assert!(!absolute_export_path(path));
        }
        #[cfg(unix)]
        assert!(absolute_export_path("/tmp/report.pdf"));
        #[cfg(windows)]{
            assert!(absolute_export_path(r"C:\Users\demo\report.pdf"));
            assert!(absolute_export_path(r"\\server\share\report.pdf"));
            for path in [r"C:report.pdf",r"\report.pdf"]{
                assert!(!absolute_export_path(path));
            }
        }
    }
    #[cfg(unix)]
    #[test]
    fn invalid_unicode_argument_does_not_hide_valid_flags(){
        use std::os::unix::ffi::OsStringExt;
        let args=[OsString::from_vec(vec![0xff]),OsString::from("--dark")];
        assert!(has_flag(&args,"--dark"));
        assert!(!has_flag(&args,"--results"));
    }
    #[cfg(windows)]
    #[test]
    fn invalid_unicode_argument_does_not_hide_valid_flags(){
        use std::os::windows::ffi::OsStringExt;
        let args=[OsString::from_wide(&[0xd800]),OsString::from("--dark")];
        assert!(has_flag(&args,"--dark"));
        assert!(!has_flag(&args,"--results"));
    }
}
