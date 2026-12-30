fn main() {
    #[cfg(target_os = "windows")]
    {
        let png_path = "../../android/app/src/main/res/drawable-nodpi/reidns_logo_mark.png";
        println!("cargo:rerun-if-changed={png_path}");
        if let Ok(out_dir) = std::env::var("OUT_DIR") {
            let ico_path = std::path::Path::new(&out_dir).join("reidns.ico");
            if let Ok(img) = image::open(png_path) {
                let resized = img.resize_exact(256, 256, image::imageops::FilterType::Lanczos3);
                if resized.save(&ico_path).is_ok() {
                    let mut res = winresource::WindowsResource::new();
                    res.set_icon(ico_path.to_str().unwrap_or(""));
                    res.set("ProductName", "ReiDns");
                    res.set("FileDescription", "ReiDns Encrypted DNS Tunnel Client");
                    res.set("CompanyName", "Alfred (AlfredRttz)");
                    let _ = res.compile();
                }
            }
        }
    }
}
