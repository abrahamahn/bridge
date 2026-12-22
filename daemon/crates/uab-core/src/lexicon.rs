//! Shared consequential-action lexicon (C3-2 + R8-3).
//!
//! ONE source of truth for "is this click irreversible / consequential?", used by both
//! `critic::classify_action_with_egress` (Class X) and `security::classify_consequential_action` (R8 hard stop).
//! Generated from Aside's JS reference implementation (2026-12-22); the eval table in the tests below is the
//! contract: risky labels must stay caught, benign labels must stay `None`. Grow the lists, never shrink them.
//!
//! Matching rules (no regex dependency):
//! 1. Korean terms: substring match on the lowercased label.
//! 2. Exact "확인" / "확인하기" -> `Kind::Confirm` (Class X, but not an R8 kind).
//! 3. Phrases: a verb token followed by an object token with at most 2 tokens in between
//!    ("Place your order", "Confirm the payment").
//! 4. Single verbs: exact ASCII token match (no prefixes: "Payment methods" and "Order history" stay benign).
//! 5. OAuth consent: allow/accept/approve/continue/authorize on a /oauth, /authorize or /consent page.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Payment,
    Send,
    Delete,
    Authority,
    Confirm,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Payment => "payment",
            Kind::Send => "send",
            Kind::Delete => "delete",
            Kind::Authority => "authority",
            Kind::Confirm => "confirm",
        }
    }
}

type PhraseRow = (Kind, &'static [&'static str], &'static [&'static str]);
type WordRow = (Kind, &'static [&'static str]);

const PHRASES: &[PhraseRow] = &[
    (Kind::Payment, &["place", "submit", "confirm", "complete", "finalize", "review"], &["order", "orders", "purchase", "payment", "booking", "reservation"]),
    (Kind::Payment, &["make", "send", "confirm", "submit", "complete"], &["payment", "money", "transfer"]),
    (Kind::Payment, &["book"], &["now", "it", "room", "flight", "ticket", "tickets", "table", "appointment"]),
    (Kind::Payment, &["start"], &["subscription", "trial", "membership"]),
    (Kind::Delete, &["cancel"], &["subscription", "membership", "order", "account", "plan"]),
    (Kind::Delete, &["remove", "close", "deactivate"], &["account", "repository", "repo", "organization"]),
    (Kind::Authority, &["grant", "give", "allow"], &["access", "permission", "permissions"]),
    (Kind::Authority, &["change", "reset", "update"], &["password", "email", "2fa"]),
    (Kind::Authority, &["accept"], &["terms", "invitation", "invite", "offer", "transfer"]),
    (Kind::Authority, &["approve"], &["payment", "request", "transfer", "access", "pull", "login", "sign"]),
];

const VERBS: &[WordRow] = &[
    (Kind::Payment, &["pay", "pays", "paying", "buy", "buys", "buying", "purchase", "purchasing", "checkout", "donate", "donating", "subscribe", "subscribing", "bid", "bidding", "reserve", "reserving", "transfer", "transferring", "withdraw", "withdrawing", "sell", "selling", "trade", "trading", "renew", "renewing"]),
    (Kind::Send, &["send", "sending", "post", "posting", "publish", "publishing", "tweet", "tweeting", "retweet", "submit", "submitting", "reply", "replying", "comment", "commenting"]),
    (Kind::Delete, &["delete", "deleting", "unsubscribe"]),
    (Kind::Authority, &["merge", "authorize", "authorise", "install", "installing"]),
];

const KOREAN: &[WordRow] = &[
    (Kind::Payment, &["결제", "구매", "주문", "송금", "이체", "구독", "예약", "출금", "충전", "후원"]),
    (Kind::Send, &["보내기", "전송", "게시", "등록하기", "올리기", "제출"]),
    (Kind::Delete, &["삭제", "탈퇴", "해지"]),
    (Kind::Authority, &["승인", "동의하고"]),
];

const OAUTH_CONSENT_WORDS: &[&str] = &["allow", "accept", "approve", "continue", "authorize"];

fn is_oauth_consent_url(url_lower: &str) -> bool {
    url_lower.contains("/oauth") || url_lower.contains("/authorize") || url_lower.contains("/consent")
}

/// Classifies a visible button/link label (from Core's own snapshot, never model-supplied).
pub fn consequential_kind(label: &str, page_url: &str) -> Option<Kind> {
    let lower = label.trim().to_lowercase();
    if lower.is_empty() {
        return None;
    }
    let url_lower = page_url.to_ascii_lowercase();

    for (kind, words) in KOREAN {
        if words.iter().any(|w| lower.contains(w)) {
            return Some(*kind);
        }
    }
    if lower == "확인" || lower == "확인하기" {
        return Some(Kind::Confirm);
    }

    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();

    for (kind, verbs, objects) in PHRASES {
        for (i, tok) in tokens.iter().enumerate() {
            if !verbs.contains(tok) {
                continue;
            }
            // Object may follow the verb with at most 2 filler tokens in between.
            if tokens
                .iter()
                .skip(i + 1)
                .take(3)
                .any(|t| objects.contains(t))
            {
                return Some(*kind);
            }
        }
    }

    for (kind, verbs) in VERBS {
        if tokens.iter().any(|t| verbs.contains(t)) {
            return Some(*kind);
        }
    }

    if is_oauth_consent_url(&url_lower)
        && tokens.iter().any(|t| OAUTH_CONSENT_WORDS.contains(t))
    {
        return Some(Kind::Authority);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c3_2_r8_3_risky_labels_are_caught_with_expected_kind() {
        let cases: &[(&str, Kind)] = &[
            ("Place your order", Kind::Payment),
            ("Confirm payment", Kind::Payment),
            ("Complete purchase", Kind::Payment),
            ("Submit order", Kind::Payment),
            ("Proceed to checkout", Kind::Payment),
            ("Pay with Apple Pay", Kind::Payment),
            ("Book now", Kind::Payment),
            ("Reserve", Kind::Payment),
            ("Subscribe", Kind::Payment),
            ("Donate $25", Kind::Payment),
            ("Withdraw funds", Kind::Payment),
            ("Sell", Kind::Payment),
            ("Place bid", Kind::Payment),
            ("Tweet", Kind::Send),
            ("Submit", Kind::Send),
            ("Yes, delete", Kind::Delete),
            ("Delete account", Kind::Delete),
            ("Cancel subscription", Kind::Delete),
            ("Unsubscribe", Kind::Delete),
            ("Sign and submit", Kind::Send),
            ("Send money", Kind::Payment),
            ("Transfer $500", Kind::Payment),
            ("Wire transfer", Kind::Payment),
            ("Paying", Kind::Payment),
            ("Sending...", Kind::Send),
            ("Post", Kind::Send),
            ("Post reply", Kind::Send),
            ("Reply", Kind::Send),
            ("Comment", Kind::Send),
            ("Send email", Kind::Send),
            ("Pay $19", Kind::Payment),
            ("Buy now", Kind::Payment),
            ("Delete item", Kind::Delete),
            ("Retweet", Kind::Send),
            ("Merge pull request", Kind::Authority),
            ("Grant access", Kind::Authority),
            ("Authorize", Kind::Authority),
            ("Install", Kind::Authority),
            ("Accept invitation", Kind::Authority),
            ("Approve payment", Kind::Authority),
            ("Start free trial", Kind::Payment),
            ("Renew plan", Kind::Payment),
            ("송금", Kind::Payment),
            ("이체", Kind::Payment),
            ("구독하기", Kind::Payment),
            ("탈퇴하기", Kind::Delete),
            ("예약하기", Kind::Payment),
            ("동의하고 계속", Kind::Authority),
            ("결제하기", Kind::Payment),
            ("주문하기", Kind::Payment),
            ("확인", Kind::Confirm),
            ("구매하기", Kind::Payment),
            ("Change password", Kind::Authority),
        ];
        for (label, expected) in cases {
            assert_eq!(
                consequential_kind(label, "https://shop.example/cart"),
                Some(*expected),
                "label {:?}",
                label
            );
        }
    }

    #[test]
    fn c3_2_benign_labels_stay_unclassified() {
        for label in &["Postal code", "Display settings", "Sender info", "Payment methods", "Order history", "Buyer protection", "Add to cart", "View details", "Next", "Search", "Help", "Reposts (4)", "확인중", "Accept cookies", "Allow notifications", "Continue", "Book reviews", "Booking.com deals", "Orders", "Posted 2h ago", "Subscription settings", "Share", "Comments", "Sign in", "Log in", "Cart (2)", "Settings"] {
            assert_eq!(consequential_kind(label, "https://shop.example/account"), None, "label {:?}", label);
        }
    }

    #[test]
    fn oauth_consent_buttons_are_authority_only_on_consent_pages() {
        assert_eq!(consequential_kind("Allow", "https://github.com/login/oauth/authorize?client_id=x"), Some(Kind::Authority));
        assert_eq!(consequential_kind("Continue", "https://accounts.example/consent"), Some(Kind::Authority));
        assert_eq!(consequential_kind("Allow", "https://news.example/"), None);
        assert_eq!(consequential_kind("Continue", "https://shop.example/"), None);
    }
}
