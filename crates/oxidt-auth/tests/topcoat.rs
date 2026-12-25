//! A Topcoat page sees the login state the mounted axum auth routes wrote.
#![cfg(feature = "topcoat")]

use axum::routing::post;
use oxidt_auth::LoggedInData;
use topcoat::{
    Result,
    context::Cx,
    router::{
        Router,
        request::Request,
        route,
        tower::{TowerLayer, TowerRoute},
    },
};
use tower_sessions::{MemoryStore, Session, SessionManagerLayer};

#[route(GET "/me")]
async fn me(cx: &Cx) -> Result<String> {
    let user = oxidt_auth::topcoat::user_session(cx).await?;
    Ok(user.data().map_or("anonymous".into(), |d| d.email))
}

async fn test_login(session: Session) {
    let data = LoggedInData {
        id: "1".into(),
        sub: "sub".into(),
        email: "ada@example.com".into(),
        username: "ada".into(),
        avatar_url: None,
        id_token: "token".into(),
    };
    oxidt_auth::login(&session, &data).await.unwrap();
}

fn app() -> Router {
    let auth = axum::Router::new().route("/auth/test-login", post(test_login));
    Router::builder()
        .route(me)
        .route(TowerRoute::any("/auth/{*rest}", auth))
        .layer(TowerLayer::new(
            SessionManagerLayer::new(MemoryStore::default()).with_secure(false),
        ))
        .build()
}

async fn body(res: topcoat::router::response::Response) -> String {
    let bytes = topcoat::router::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn page_reads_session_written_by_axum_route() {
    let app = app();

    let res = app
        .handle(Request::get("/me").body(().into()).unwrap())
        .await;
    assert_eq!(body(res).await, "anonymous");

    let res = app
        .handle(
            Request::post("/auth/test-login")
                .header("host", "localhost")
                .header("origin", "http://localhost")
                .body(().into())
                .unwrap(),
        )
        .await;
    assert!(res.status().is_success(), "login: {}", res.status());
    let cookie = res.headers()["set-cookie"].to_str().unwrap();
    let cookie = cookie.split(';').next().unwrap().to_owned();

    let res = app
        .handle(
            Request::get("/me")
                .header("cookie", cookie)
                .body(().into())
                .unwrap(),
        )
        .await;
    assert_eq!(body(res).await, "ada@example.com");
}

#[cfg(feature = "local-login")]
mod login_page {
    use super::body;
    use oxidt_auth::topcoat::local_login_page;
    use topcoat::{
        Result,
        router::{Router, page, request::Request},
        view::{View, view},
    };

    #[page("/login")]
    async fn login(cx: &topcoat::context::Cx) -> Result<impl View> {
        let config = topcoat::router::request::extensions(cx)
            .get::<oxidt_auth::AuthConfig>()
            .unwrap();
        Ok(
            view! { local_login_page(redirect_url: "/home", open_registration: config.open_registration) },
        )
    }

    async fn render(accept_language: &str, open_registration: bool) -> String {
        let app = Router::builder().page(login).build();
        let req = Request::get("/login")
            .extension(oxidt_auth::AuthConfig {
                open_registration,
                ..Default::default()
            })
            .header("accept-language", accept_language)
            .body(().into())
            .unwrap();
        body(app.handle(req).await).await
    }

    #[tokio::test]
    async fn renders_every_step_and_the_unescaped_script() {
        let html = render("en", false).await;
        assert!(!html.contains("No account yet?"));
        assert!(!html.contains("Sign in or create an account"));
        assert!(!html.contains("Account created"));
        assert!(html.contains("We sent a verification code to"));
        for step in [
            "email",
            "passkey",
            "passkey-retry",
            "offer",
            "tos",
            "password",
            "otp",
            "verifying",
            "success",
        ] {
            assert!(
                html.contains(&format!("data-step=\"{step}\"")),
                "missing {step}"
            );
        }
        assert!(html.contains("data-redirect=\"/home\""));
        assert!(html.contains("role=\"alert\""), "errors are announced");
        assert!(html.contains("<script>// Drives the Topcoat"));
        assert!(html.contains("type=\"application/json\">{}</script>"));
    }

    #[tokio::test]
    async fn negotiates_german() {
        let html = render("de", true).await;
        let markup = html.split("<script").next().unwrap();
        assert!(markup.contains("Anmelden oder Konto erstellen"));
        assert!(markup.contains("Noch kein Konto?"));
        assert!(
            html.contains("\"Back\""),
            "German catalog is shipped to the script"
        );
    }
}

mod ferriskey_login_page {
    use super::body;
    use oxidt_auth::topcoat::ferriskey_login_page;
    use topcoat::{
        Result,
        router::{Router, page, query_params, request::Request},
        view::{View, view},
    };

    #[query_params]
    struct LoginQuery {
        redirect_url: Option<String>,
        embed: Option<bool>,
        open_registration: Option<bool>,
    }

    #[page("/login")]
    async fn login(cx: &topcoat::context::Cx) -> Result<impl View> {
        let query = query_params::<LoginQuery>(cx).ok();
        let redirect_url = query
            .and_then(|q| q.redirect_url.clone())
            .unwrap_or_default();
        let embed = query.and_then(|q| q.embed).unwrap_or_default();
        let open_registration = query.and_then(|q| q.open_registration).unwrap_or_default();
        Ok(
            view! { ferriskey_login_page(redirect_url: &redirect_url, embed: embed, open_registration: open_registration) },
        )
    }

    async fn render(query: &str, accept_language: &str) -> String {
        let app = Router::builder().page(login).build();
        let req = Request::get(format!("/login?{query}"))
            .header("accept-language", accept_language)
            .body(().into())
            .unwrap();
        body(app.handle(req).await).await
    }

    #[tokio::test]
    async fn renders_every_step_and_the_unescaped_script() {
        let html = render("redirect_url=/home", "en").await;
        assert!(!html.contains("No account yet?"));
        assert!(!html.contains("Sign in or create an account"));
        assert!(!html.contains("Account created"));
        assert!(html.contains("We sent a verification code to"));
        for step in [
            "email",
            "detecting",
            "passkey",
            "password",
            "otp",
            "tos",
            "verifying",
            "success",
        ] {
            assert!(
                html.contains(&format!("data-step=\"{step}\"")),
                "missing {step}"
            );
        }
        assert!(html.contains("data-redirect=\"/home\""));
        assert!(html.contains("role=\"alert\""), "errors are announced");
        assert!(html.contains("data-start=\"email\""));
        assert!(html.contains("<h1 class=\"text-2xl font-bold\">Welcome</h1>"));
        assert!(html.contains("<script>// Drives the Topcoat `ferriskey_login_page`"));
        assert!(html.contains("type=\"application/json\">{}</script>"));
    }

    #[tokio::test]
    async fn drops_an_offsite_redirect() {
        let html = render("redirect_url=//evil.example", "en").await;
        assert!(html.contains("data-redirect=\"\""));
        assert!(!html.contains("evil.example"));
    }

    #[tokio::test]
    async fn embed_leaves_out_the_frame() {
        let html = render("redirect_url=/home&embed=true", "en").await;
        assert!(html.contains("data-step=\"email\""));
        assert!(!html.contains("card-body"));
        assert!(!html.contains("min-h-screen"));
    }

    #[tokio::test]
    async fn starts_on_terms_when_asked() {
        let html = render("redirect_url=/home%3Faccept_tos%3Dtrue", "en").await;
        assert!(html.contains("data-start=\"tos\""));
    }

    #[tokio::test]
    async fn negotiates_german() {
        let html = render("redirect_url=/home&open_registration=true", "de").await;
        let markup = html.split("<script").next().unwrap();
        assert!(markup.contains("Anmelden oder Konto erstellen"));
        assert!(markup.contains("Noch kein Konto?"));
        assert!(
            html.contains("\"Back\""),
            "German catalog is shipped to the script"
        );
    }
}
