//! The second step on the pages (auth.md "Pages"): asked for after the first proof of a person who has one, before
//! there is a cookie, and before a code for a project in which their account has one of its own. Once more when they
//! change something on `/account` and passed it more than ten minutes ago.
//!
//! Every way in ends in [`sign_in`]. What it writes signs nobody in whose second step has not been passed
//! ([`store::enter`]), so no way can forget to ask.

use std::collections::HashMap;

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::response::Response;
use http::header::RETRY_AFTER;
use http::{HeaderValue, StatusCode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::provider::connect_login;
use super::{Context, Post, context, post};
use crate::enduser::authorize::{self, continue_flow};
use crate::enduser::clients::Client;
use crate::enduser::factors::{
    self, Answers, Ask, Check, Kind, Look, Outcome, Owner, Proof, Slow, Verdict, Writes, Written,
};
use crate::enduser::flow::{self, Flow, token_hash};
use crate::enduser::not_me::{About, App, Button};
use crate::enduser::pages::{APP_CODE, Page, T, html_to};
use crate::enduser::provider::Person;
use crate::enduser::store::{self, Attempt, Login, NewSession, Rehash, Session, User, Way};
use crate::enduser::web::{self, Ctx, failure_page, message_page, pairs, see_other};
use crate::enduser::{connect, limit_tripped, notices, passkeys};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use crate::wsdb::Conn;

// ------------------------------------------------------------------ after the first step

/// Somebody who has proved on these pages who they are. For a person without a second step that is all.
pub(super) struct Proven<'a> {
    pub user: Uuid,
    /// The person's address.
    pub email: &'a str,
    pub way: Way<'a>,
    /// The check of the password that proved it, and a new hash of it when the old one has older parameters.
    pub attempt: Option<&'a Attempt>,
    pub rehash: Option<&'a Rehash>,
    pub then: Then<'a>,
}

/// What is written together with the session, and so only after the second step.
#[derive(Clone, Copy)]
pub(super) enum Then<'a> {
    Nothing,
    /// The hash of a new password; `reset`: in place of a forgotten one.
    Password {
        hash: &'a str,
        reset: bool,
    },
    /// A provider's login that signs them in from now on.
    Login(&'a Person),
}

impl<'a> Proven<'a> {
    /// `user` came in by `way`, and nothing more.
    pub fn of(user: &'a User, way: impl Into<Way<'a>>) -> Self {
        Self { user: user.id, email: &user.email, way: way.into(), attempt: None, rehash: None, then: Then::Nothing }
    }

    /// Adds what signs them in with the cookie `token`, after `step` when they have a second one. Returns the place of
    /// the session in the results: without it nothing else is written.
    fn enter(&self, state: &AppState, ctx: &Ctx, writes: &mut Writes, token: &str, step: Option<&Proof>) -> usize {
        let id = Uuid::now_v7();
        let replaced = ctx.sso_token().map(|token| token_hash(&token));
        let session = NewSession {
            id,
            user_id: self.user,
            token_hash: &token_hash(token),
            way: self.way,
            ip: ctx.raw_ip.map(|ip| ip.to_string()),
            user_agent: ctx.user_agent(),
            replaces: replaced.as_deref(),
            attempt: self.attempt,
            project_id: None,
            step,
        };
        let opened = store::enter(writes, &session);
        match self.then {
            Then::Nothing => {}
            Then::Password { hash, reset } => {
                store::new_password(writes, self.user, hash, self.email, id);
                if let Some(site) = passkeys::pages_of(state, &ctx.tenant).filter(|_| reset) {
                    writes.count_passkeys(self.user, &site.name);
                }
            }
            Then::Login(person) => connect_login(writes, person, Some(id)),
        }
        if let Some((sql, params)) = self.rehash.map(|rehash| rehash.statement(self.user, Some(id))) {
            writes.add(sql, params);
        }
        opened
    }

    /// They are in: the cookies, and on with the flow.
    async fn entered(
        &self,
        state: &AppState,
        ctx: &Ctx,
        mut conn: Conn,
        c: &Context,
        token: &str,
        written: Written,
    ) -> Response {
        if let Then::Password { reset: true, .. } = self.then {
            let button = Button::of(state, ctx, c.lang, None, About::PasswordChanged, written.since, self.email);
            let (passkeys, button) = (written.passkeys, button.as_ref());
            notices::password_changed(state, &ctx.tenant, c.lang, self.email, passkeys, None, button);
        }
        let device = notices::device_seen(state, ctx, &mut conn, self.user, self.email, c.lang, token).await;
        let cookies = [flow::sso_cookie(token), device];
        let page = continue_flow(state, ctx, &mut conn, c.flow.as_ref(), token, &cookies).await;
        drop(conn);
        match self.then {
            // Whoever sets a new password knows with this answer that everybody else is out.
            Then::Password { .. } => written.ended.tell(state, ctx.tenant.workspace_id).await,
            // At most this browser's session from before.
            _ => written.ended.tell_later(state, ctx.tenant.workspace_id),
        }
        page
    }

    /// Nobody was signed in: whoever has a second step is asked for it, and what they proved waits with a ticket.
    async fn wait(&self, ctx: &Ctx, conn: &mut Conn, pre: &str) -> AppResult<Waits> {
        let id = Uuid::now_v7();
        let data = serde_json::to_value(Waiting::of(self)).map_err(AppError::internal)?;
        let mut writes = Writes::default();
        let made = factors::ticket(&mut writes, id, self.user, data, self.attempt);
        let over = self.attempt.map(|attempt| attempt.failed_if_over(&mut writes, self.user));
        if let Some((sql, params)) = self.rehash.map(|rehash| rehash.statement(self.user, None)) {
            writes.add(sql, params);
        }
        let written = writes.run(conn).await?;
        if written.wrote(made) {
            return Ok(Waits::With(ctx.macs.seal_json(TICKET, pre, &Ticket { id, user: self.user })));
        }
        Ok(if over.is_some_and(|at| written.wrote(at)) { Waits::Over } else { Waits::Not })
    }
}

/// What [`Proven::wait`] found.
enum Waits {
    /// The sealed ticket.
    With(String),
    /// The attempt of their password is over, and counted as a failure.
    Over,
    /// They have no second step.
    Not,
}

/// Signs `proven` in and goes on with the flow, or asks for their second step first. `None`: the attempt of their
/// password is over ([`Attempt`]). It is counted, and the caller answers exactly like a wrong one. Or their passkey is
/// gone, or what it has signed was used before: then nothing more is asked, for it was to be both steps. Or the login
/// that they came with is gone, or the proof of their address is good for nothing by now ([`Way::proved_at`]).
pub(super) async fn sign_in(
    state: &AppState,
    ctx: &Ctx,
    mut conn: Conn,
    (c, pre): (&Context, &str),
    proven: &Proven<'_>,
) -> AppResult<Option<Response>> {
    // Twice, because their last factor may go between the two writes.
    for _ in 0..2 {
        let token = flow::new_token()?;
        let mut writes = Writes::default();
        let opened = proven.enter(state, ctx, &mut writes, &token, None);
        let written = writes.run(&mut conn).await?;
        if written.wrote(opened) {
            return Ok(Some(proven.entered(state, ctx, conn, c, &token, written).await));
        }
        if proven.way.passkey.is_some() {
            return Ok(None);
        }
        match proven.wait(ctx, &mut conn, pre).await? {
            Waits::With(ticket) => return Ok(Some(see_other(&href(c, &ticket), &[]))),
            Waits::Over => return Ok(None),
            Waits::Not => {}
        }
    }
    if proven.way.login.is_some() || proven.way.proved_at.is_some() {
        return Ok(None);
    }
    Err(AppError::internal("sign-in session not opened"))
}

/// [`sign_in`] of somebody who typed no password.
pub(super) async fn signed_in(
    state: &AppState,
    ctx: &Ctx,
    conn: Conn,
    (c, pre): (&Context, &str),
    proven: &Proven<'_>,
) -> Response {
    match sign_in(state, ctx, conn, (c, pre), proven).await {
        Ok(Some(page)) => page,
        Ok(None) => start_over(ctx, c, T::Expired),
        Err(err) => failure_page(ctx, c.lang, err),
    }
}

/// What waits with a ticket ([`Proven`]).
#[derive(Serialize, Deserialize)]
struct Waiting {
    amr: String,
    /// The login that they came with: its provider, issuer and subject.
    provider: Option<String>,
    issuer: Option<String>,
    subject: Option<String>,
    /// Since when the password that they typed is the password: with another one meanwhile the ticket is good for
    /// nothing.
    set_at: Option<String>,
    /// When they proved the address, for a new password ([`Way::proved_at`]).
    proved_at: Option<i64>,
    password: Option<NewPassword>,
    /// The login that is connected with it.
    login: Option<Person>,
}

#[derive(Serialize, Deserialize)]
struct NewPassword {
    hash: String,
    reset: bool,
}

impl Waiting {
    fn of(proven: &Proven<'_>) -> Self {
        let (password, login) = match proven.then {
            Then::Nothing => (None, None),
            Then::Password { hash, reset } => (Some(NewPassword { hash: hash.to_owned(), reset }), None),
            // The page has the flow.
            Then::Login(person) => (None, Some(Person { flow: String::new(), ..person.clone() })),
        };
        let came = proven.way.login;
        Self {
            amr: proven.way.amr.to_owned(),
            provider: came.map(|login| login.provider.to_owned()),
            issuer: came.and_then(|login| login.issuer).map(str::to_owned),
            subject: came.map(|login| login.subject.to_owned()),
            set_at: proven.attempt.and_then(|attempt| attempt.set_at.clone()),
            proved_at: proven.way.proved_at,
            password,
            login,
        }
    }

    fn attempt(&self) -> Option<Attempt> {
        self.set_at.clone().map(Attempt::waited)
    }

    fn proven<'a>(&'a self, user: Uuid, email: &'a str, attempt: Option<&'a Attempt>) -> Proven<'a> {
        let then = match (&self.password, &self.login) {
            (Some(password), _) => Then::Password { hash: &password.hash, reset: password.reset },
            (None, Some(person)) => Then::Login(person),
            (None, None) => Then::Nothing,
        };
        let login = self.provider.as_deref().zip(self.subject.as_deref());
        let login = login.map(|(provider, subject)| Login { provider, issuer: self.issuer.as_deref(), subject });
        let way = Way { login, proved_at: self.proved_at, ..Way::from(self.amr.as_str()) };
        Proven { user, email, way, attempt, rehash: None, then }
    }
}

// ------------------------------------------------------------------ the page

const TICKET: &[u8] = b"second-step/v1/";

/// What the page has of somebody who is not in yet, sealed for their browser.
#[derive(Serialize, Deserialize)]
struct Ticket {
    #[serde(rename = "i")]
    id: Uuid,
    #[serde(rename = "u")]
    user: Uuid,
}

fn href(c: &Context, ticket: &str) -> String {
    let given = [("flow", c.sealed.as_str()), ("ticket", ticket)].into_iter().filter(|(_, value)| !value.is_empty());
    format!("/signin/step?{}", given.map(|(name, value)| format!("{name}={value}")).collect::<Vec<_>>().join("&"))
}

/// The page for somebody who is signed in and comes from `/account`.
pub(crate) const AGAIN: &str = "/signin/step?for=account";

/// `GET /signin/step?flow=…&ticket=…` (`recovery=1`: for a recovery code). Without a ticket the browser is signed in,
/// and the account of the flow's project has a second step of its own; with `for=account` it is the person's.
pub async fn page(State(state): State<AppState>, ctx: Ctx, RawQuery(query): RawQuery) -> Response {
    if let Err(limited) = ctx.page_limit(&state) {
        return limited;
    }
    let q = pairs(query.as_deref().unwrap_or("").as_bytes()).unwrap_or_default();
    let c = match context(&state, &ctx, q.get("flow"), None).await {
        Ok(c) => c,
        Err(page) => return page,
    };
    let (pre, cookie) = match ctx.pre_session() {
        Ok(found) => found,
        Err(err) => return failure_page(&ctx, c.lang, err),
    };
    let page = match Step::of(&state, &ctx, (&c, pre.as_str()), &q, false).await {
        Ok((step, conn)) => step.show(conn, &Typed::of(&q), None).await,
        Err(page) => page,
    };
    web::with_cookies(page, &[cookie])
}

/// `POST /signin/step` (`flow`, `ticket` or `for`, `code`, `factor` or `recovery`): a right code signs the person in,
/// or sends them on to the app or back to `/account`.
pub async fn answer(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let Post { form, c, pre } = match post(&state, &ctx, &body).await {
        Ok(post) => post,
        Err(page) => return page,
    };
    match Step::of(&state, &ctx, (&c, pre.as_str()), &form, true).await {
        Ok((step, conn)) => step.answer(conn, &Typed::of(&form)).await,
        Err(page) => page,
    }
}

/// Whose second step is asked for.
enum Whose<'a> {
    /// The person's, with their sealed ticket.
    Person(&'a str),
    /// That of their account in the project that the flow goes to.
    Account { flow: &'a Flow, client: &'a Client, session: Box<Session> },
    /// The person's, who is signed in with this session: `/account` asks for a recent one.
    Again(Uuid),
}

/// One request to the page.
struct Step<'a> {
    state: &'a AppState,
    ctx: &'a Ctx,
    c: &'a Context,
    pre: &'a str,
    whose: Whose<'a>,
    ask: Ask,
    /// It is a form.
    posted: bool,
}

/// Why a code opens nothing.
pub(crate) enum Refusal {
    /// None was typed, or for no device of theirs.
    Nothing,
    Wrong(Kind),
    /// It was right, and somebody has used it.
    Used(Kind),
    /// It is looked at first.
    Slow(Slow),
    /// None is looked at for so many seconds.
    Locked(i64),
    /// There is nothing to answer any more ([`Step::open`]).
    Closed,
    /// Behind a pointer: it is the largest by far, and every answer to a code would carry its room.
    Failed(Box<AppError>),
}

impl From<AppError> for Refusal {
    fn from(err: AppError) -> Self {
        Self::Failed(Box::new(err))
    }
}

/// What a form brings, or the address of the page.
pub(crate) struct Typed {
    pub code: String,
    pub recovery: bool,
    /// The device that shows the code.
    pub factor: Option<Uuid>,
}

impl Typed {
    fn of(form: &HashMap<String, String>) -> Self {
        Self {
            code: form.get("code").map(|code| code.trim().to_owned()).unwrap_or_default(),
            recovery: form.contains_key("recovery"),
            factor: form.get("factor").and_then(|id| Uuid::try_parse(id).ok()),
        }
    }

    pub fn check(&self, state: &AppState, workspace: Uuid, look: &Look) -> Result<Proof, Refusal> {
        if self.code.is_empty() {
            return Err(Refusal::Nothing);
        }
        let (kind, checked) = if self.recovery {
            (Kind::RecoveryCode, look.check_recovery(&self.code))
        } else {
            let device = look.devices().find(|device| Some(device.id) == self.factor).ok_or(Refusal::Nothing)?;
            (device.kind, look.check(&state.keyring, workspace, device, &self.code)?)
        };
        proof_of(state, workspace, kind, checked)
    }
}

/// What a code that was looked at proves, or why it does not.
pub(crate) fn proof_of(state: &AppState, workspace: Uuid, kind: Kind, checked: Check) -> Result<Proof, Refusal> {
    match checked {
        Check::Right(proof) => Ok(proof),
        Check::Wrong => Err(Refusal::Wrong(kind)),
        Check::Used => Err(Refusal::Used(kind)),
        Check::Slow(slow) => Err(Refusal::Slow(slow)),
        Check::Locked { limit, wait } => {
            limit_tripped(state, workspace, limit);
            Err(Refusal::Locked(wait))
        }
    }
}

impl<'a> Step<'a> {
    async fn of(
        state: &'a AppState,
        ctx: &'a Ctx,
        (c, pre): (&'a Context, &'a str),
        given: &'a HashMap<String, String>,
        posted: bool,
    ) -> Result<(Self, Conn), Response> {
        let failed = |err| failure_page(ctx, c.lang, err);
        let of = |whose, owner, session, answers| {
            let ask = Ask { owner, session, preview: None, address: ctx.ip, answers };
            Self { state, ctx, c, pre, whose, ask, posted }
        };
        if let Some(ticket) = given.get("ticket") {
            let opened: Option<Ticket> = ctx.macs.open_json(TICKET, pre, ticket);
            let Some(Ticket { id, user }) = opened else { return Err(start_over(ctx, c, T::Expired)) };
            let conn = connect(state, ctx.tenant.workspace_id).await.map_err(failed)?;
            return Ok((of(Whose::Person(ticket), Owner::Person(user), None, Some(Answers::Ticket(id))), conn));
        }
        if given.contains_key("for") {
            return match authorize::current_session(state, ctx, None).await {
                Ok(Some((conn, session, _))) => {
                    Ok((of(Whose::Again(session.id), Owner::Person(session.user.id), Some(session.id), None), conn))
                }
                Ok(None) => Err(see_other("/signin", &[])),
                Err(err) => Err(failed(err)),
            };
        }
        let (Some(flow), Some(client)) = (&c.flow, c.client.as_deref()) else {
            return Err(start_over(ctx, c, T::Expired));
        };
        if client.redirect_env(&flow.redirect_uri).is_none() {
            return Err(message_page(ctx, None, c.lang, StatusCode::BAD_REQUEST, T::BadClient));
        }
        let project = client.row.project_id;
        match authorize::current_session(state, ctx, Some(project)).await {
            Ok(Some((_, session, _))) if session.project_banned => Err(authorize::banned(ctx, client, c.lang, flow)),
            Ok(Some((conn, session, _))) => match session.account {
                Some(id) => {
                    let asks = Some(session.id);
                    let whose = Whose::Account { flow, client, session: Box::new(session) };
                    Ok((of(whose, Owner::Account { project, id }, asks, None), conn))
                }
                None => Err(see_other(&format!("/consent?flow={}", c.sealed), &[])),
            },
            Ok(None) => Err(see_other(&format!("/signin?flow={}", c.sealed), &[])),
            Err(err) => Err(failed(err)),
        }
    }

    /// The app that it guards; none: these pages, and with them every app of the workspace.
    fn app(&self) -> Option<App<'_>> {
        match &self.whose {
            Whose::Person(_) | Whose::Again(_) => None,
            Whose::Account { client, .. } => Some(client.app()),
        }
    }

    /// A code is still asked for: no ban came, and the ticket was not used, is not too old and had less than five wrong
    /// ones, for a second step that is still there. Without one they sign in again.
    fn open(&self, look: &Look) -> bool {
        let lasts = match &self.whose {
            Whose::Person(_) => {
                look.guarded() && look.challenge.as_ref().is_some_and(|ticket| !ticket.expired && !ticket.over())
            }
            Whose::Account { .. } | Whose::Again(_) => look.session.is_some(),
        };
        lasts && !look.banned
    }

    /// The page that says why it is not.
    fn shut(&self, look: &Look) -> Response {
        let (ctx, c) = (self.ctx, self.c);
        match &self.whose {
            Whose::Account { flow, client, .. } if look.banned => authorize::banned(ctx, client, c.lang, flow),
            Whose::Person(_) | Whose::Again(_) if look.banned => {
                message_page(ctx, c.client.as_deref(), c.lang, StatusCode::FORBIDDEN, T::CannotSignIn)
            }
            _ => start_over(ctx, c, if look.wait() > 0 { T::TooMany } else { T::Expired }),
        }
    }

    /// The page as things are now, with what was `wrong` in what they `typed`.
    async fn show(self, mut conn: Conn, typed: &Typed, wrong: Option<(T, StatusCode)>) -> Response {
        let (ctx, c) = (self.ctx, self.c);
        let look = match factors::read(&mut conn, &self.ask).await {
            Ok(Some(look)) => look,
            Ok(None) => return start_over(ctx, c, T::Expired),
            Err(err) => return failure_page(ctx, c.lang, err.into()),
        };
        if !self.open(&look) {
            return self.shut(&look);
        }
        match &self.whose {
            // Nothing is asked for any more.
            Whose::Account { flow, client, session } if !look.guarded() => {
                authorize::finish(ctx, &mut conn, flow, client, session, &[], self.posted).await
            }
            Whose::Again(_) if !look.guarded() => see_other("/account", &[]),
            _ => self.render(&look, typed, wrong),
        }
    }

    fn render(&self, look: &Look, typed: &Typed, wrong: Option<(T, StatusCode)>) -> Response {
        let (ctx, c) = (self.ctx, self.c);
        let recovery = typed.recovery && look.codes_left() > 0;
        // What says whose it is, in the form and in the address.
        let (hidden, here) = match &self.whose {
            Whose::Person(ticket) => (Some(("ticket", *ticket)), href(c, ticket)),
            Whose::Account { .. } => (None, href(c, "")),
            Whose::Again(_) => (Some(("for", "account")), AGAIN.to_owned()),
        };
        let mut page = Page::new(c.lang);
        let title = page.t(T::StepTitle);
        page.h1(title);
        page.error(wrong.map(|(text, _)| page.t(text)));
        let ask = page.t(if recovery { T::StepAskRecovery } else { T::StepAsk });
        let name = self.app().map_or(ctx.tenant.workspace_name.as_str(), |app| app.name);
        page.p(&ask.replace("{name}", name));
        let devices: Vec<(String, String)> = look
            .devices()
            .zip(1..)
            .map(|(device, n)| {
                let unnamed = || page.t(T::StepUnnamed).replace("{n}", &format!("{n}"));
                (device.id.to_string(), if device.name.is_empty() { unnamed() } else { device.name.clone() })
            })
            .collect();
        let mut hidden: Vec<(&str, &str)> = hidden.into_iter().chain([("flow", c.sealed.as_str())]).collect();
        match devices.as_slice() {
            _ if recovery => hidden.push(("recovery", "1")),
            [(only, _)] => hidden.push(("factor", only.as_str())),
            _ => {}
        }
        page.form("/signin/step", &ctx.macs.csrf(self.pre), &hidden);
        if recovery {
            let field = "autocomplete=\"off\" autocapitalize=\"none\" spellcheck=\"false\" maxlength=\"40\"";
            page.input(page.t(T::RecoveryCode), "code", "text", "", field);
        } else {
            if devices.len() > 1 {
                let chosen = typed.factor.map(|id| id.to_string()).unwrap_or_default();
                page.select(page.t(T::StepDevice), "factor", &devices, &chosen);
            }
            page.input(page.t(T::Code), "code", "text", "", APP_CODE);
        }
        page.button(page.t(T::Verify), None, false);
        page.end_form();
        if look.codes_left() > 0 {
            let (text, more) = if recovery { (T::StepUseDevice, "") } else { (T::StepUseRecovery, "&recovery=1") };
            page.link(&format!("{here}{more}"), page.t(text));
        }
        page.small(page.t(T::StepLost));
        match &self.whose {
            Whose::Person(_) => page.link(&c.href("signin"), page.t(T::StartOver)),
            Whose::Again(_) => page.link("/account", page.t(T::StepBack)),
            Whose::Account { flow, .. } => {
                page.small(page.t(T::StepForeign));
                let fresh = Flow { fresh: true, ..Flow::clone(flow) };
                page.link(&format!("/signin?flow={}", ctx.macs.flow(&fresh)), page.t(T::UseAnotherAccount))
            }
        };
        let status = wrong.map_or(StatusCode::OK, |(_, status)| status);
        html_to(status, page.render(title, &ctx.brand(c.client.as_deref())), &c.form_targets())
    }

    /// Looks at what was typed while the owner is locked. A right code is written down with what `enter` adds; a wrong
    /// one is counted.
    async fn settle<D>(
        &self,
        conn: &mut Conn,
        typed: &Typed,
        enter: impl Fn(&Look, &Proof, &mut Writes) -> Result<D, Refusal>,
    ) -> Result<(D, Written), Refusal> {
        let (tenant, lang) = (&self.ctx.tenant, self.c.lang);
        let decide = |look: &Look| {
            if !self.open(look) {
                return Err(Refusal::Closed);
            }
            let proof = match typed.check(self.state, tenant.workspace_id, look) {
                Ok(proof) => proof,
                Err(Refusal::Wrong(kind)) => return Ok(Verdict::Wrong(kind)),
                Err(Refusal::Slow(slow)) => return Ok(Verdict::Slow(slow)),
                Err(refusal) => return Err(refusal),
            };
            let mut writes = factors::passed(&self.ask, look, &proof);
            let done = enter(look, &proof, &mut writes)?;
            Ok(Verdict::Write(done, writes))
        };
        match factors::settle(self.state, tenant.workspace_id, conn, &self.ask, decide).await? {
            Outcome::Written(done, written) => {
                notices::own_step(self.state, self.ctx, lang, self.app(), &written);
                Ok((done, written))
            }
            Outcome::Wrong(kind, locked) => {
                if let Some(locked) = locked {
                    notices::codes_locked(self.state, self.ctx, lang, self.app(), &locked);
                }
                Err(Refusal::Wrong(kind))
            }
            Outcome::Refused(refusal) => Err(refusal),
            Outcome::Gone | Outcome::Taken => Err(Refusal::Closed),
        }
    }

    async fn answer(self, mut conn: Conn, typed: &Typed) -> Response {
        let (state, ctx, c) = (self.state, self.ctx, self.c);
        // The cookie of the person, or the code for the app.
        let token = match flow::new_token() {
            Ok(token) => token,
            Err(err) => return failure_page(ctx, c.lang, err),
        };
        let refusal = match &self.whose {
            Whose::Person(_) => {
                let entered = self.settle(&mut conn, typed, |look, proof, writes| {
                    let data = look.challenge.as_ref().map(|ticket| ticket.data.clone()).ok_or(Refusal::Closed)?;
                    let waiting: Waiting = serde_json::from_value(data).map_err(AppError::internal)?;
                    let email = look.email.clone().unwrap_or_default();
                    let attempt = waiting.attempt();
                    let proven = waiting.proven(look.user, &email, attempt.as_ref());
                    let opened = proven.enter(state, ctx, writes, &token, Some(proof));
                    if let Then::Password { .. } = proven.then {
                        let (sql, params) = factors::forgive(self.ask.owner);
                        writes.add(sql, params);
                    }
                    Ok((opened, look.user, email, waiting))
                });
                match entered.await {
                    Ok(((opened, user, email, waiting), written)) if written.wrote(opened) => {
                        let proven = waiting.proven(user, &email, None);
                        return proven.entered(state, ctx, conn, c, &token, written).await;
                    }
                    // The password that they came with is another one by now, or the login is gone.
                    Ok(_) => Refusal::Closed,
                    Err(refusal) => refusal,
                }
            }
            Whose::Account { flow, client, session } => {
                let hash = flow::bound_hash(flow.preview, &token);
                let entered = self.settle(&mut conn, typed, |_, proof, writes| {
                    Ok(store::grant(writes, &authorize::new_grant(flow, client, session, &hash, Some(proof))))
                });
                match entered.await {
                    Ok((made, written)) if written.wrote(made) => {
                        drop(conn);
                        written.ended.tell(state, ctx.tenant.workspace_id).await;
                        return authorize::to_client(ctx, flow, client, &token, &[], true);
                    }
                    // The sign-in has ended meanwhile.
                    Ok((_, written)) => {
                        written.ended.tell_later(state, ctx.tenant.workspace_id);
                        Refusal::Closed
                    }
                    Err(refusal) => refusal,
                }
            }
            Whose::Again(session) => {
                let stepped = self.settle(&mut conn, typed, |_, proof, writes| {
                    factors::stepped(writes, *session, proof);
                    Ok(())
                });
                match stepped.await {
                    Ok(_) => return see_other("/account", &[]),
                    Err(refusal) => refusal,
                }
            }
        };
        let (wrong, wait) = match refusal {
            Refusal::Failed(err) => return failure_page(ctx, c.lang, *err),
            Refusal::Nothing | Refusal::Closed | Refusal::Slow(_) => (None, None),
            Refusal::Wrong(kind) | Refusal::Used(kind) => {
                let text = if kind == Kind::RecoveryCode { T::StepWrongRecovery } else { T::StepWrong };
                (Some((text, StatusCode::UNAUTHORIZED)), None)
            }
            Refusal::Locked(wait) => (Some((T::StepLocked, StatusCode::TOO_MANY_REQUESTS)), Some(wait)),
        };
        let mut page = self.show(conn, typed, wrong).await;
        if let Some(wait) = wait {
            page.headers_mut().insert(RETRY_AFTER, HeaderValue::from(wait));
        }
        page
    }
}

/// There is nothing to answer here: they sign in from the beginning.
fn start_over(ctx: &Ctx, c: &Context, why: T) -> Response {
    let status = if matches!(why, T::TooMany) { StatusCode::TOO_MANY_REQUESTS } else { StatusCode::BAD_REQUEST };
    let mut page = Page::new(c.lang);
    let title = page.t(T::SignIn);
    page.h1(title);
    page.error(Some(page.t(why)));
    page.link(&c.href("signin"), page.t(T::StartOver));
    html_to(status, page.render(title, &ctx.brand(c.client.as_deref())), &c.form_targets())
}
