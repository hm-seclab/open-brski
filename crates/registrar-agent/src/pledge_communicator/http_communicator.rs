use brski_prm_artifacts::token_type::{DataInterchangeFormat, PKCS7_CERTS_ONLY};
use common::{media_type::same_essence, server_error::ServerError};
use reqwest::{
    header::{ACCEPT, CONTENT_TYPE},
    Response, StatusCode,
};
use tracing::event;

use super::{DiscoveredPledge, PledgeCommunicator, PledgeCtx};

#[derive(Debug, Clone)]
pub struct HTTPCommunicator {
    client: reqwest::Client,
}

impl HTTPCommunicator {
    pub fn new(client: reqwest::Client) -> Self {
        Self { client }
    }
}

/// Checks the response's Content-Type by type and subtype; parameters and case do not matter.
fn check_content_type(response: &Response, expected: &str) -> Result<(), ServerError> {
    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .ok_or_else(|| ServerError::BadResponse("No content type in response".to_string()))?;
    match content_type.to_str() {
        Ok(content_type) if same_essence(content_type, expected) => Ok(()),
        _ => Err(ServerError::BadResponse(format!(
            "Wrong content type in response - Expected: {expected}, Actual: {content_type:?}"
        ))),
    }
}

/// The non-standard endpoints /dif and /pi answer 404 on pledges that do not have them.
fn not_found_or(response: &Response, what: &str) -> Result<(), ServerError> {
    match response.status() {
        StatusCode::NOT_FOUND => Err(ServerError::NotFound(format!("Pledge has no {what}"))),
        status if !status.is_success() => Err(ServerError::BadResponse(format!(
            "Requesting {what} from pledge failed, reason: {status}"
        ))),
        _ => Ok(()),
    }
}

#[async_trait::async_trait]
impl PledgeCommunicator for HTTPCommunicator {
    #[tracing::instrument(skip(self, trigger, ctx))]
    async fn send_pvr_trigger(
        &self,
        trigger: Vec<u8>,
        ctx: PledgeCtx,
    ) -> Result<Vec<u8>, common::server_error::ServerError> {
        let url = format!("{}/.well-known/brski/tpvr", ctx.pledge_url);

        event!(tracing::Level::INFO, "Sending PVR to pledge at: {}", url);

        let response = self
            .client
            .post(url)
            .header(
                ACCEPT,
                ctx.pledge_info.supported_voucher_type.as_content_type(),
            )
            .header(
                CONTENT_TYPE,
                ctx.pledge_info.data_interchance_format.as_content_type(),
            )
            .body(trigger)
            .send()
            .await?;

        if !response.status().is_success() {
            return Err(ServerError::BadResponse(format!(
                "{}, {}",
                "Sending TPVR to pledge failed",
                response.status()
            )));
        }

        check_content_type(
            &response,
            ctx.pledge_info.supported_voucher_type.as_content_type(),
        )?;

        let response_data = common::util::read_body(response).await?;

        std::result::Result::Ok(response_data.to_vec())
    }

    #[tracing::instrument(skip(self, trigger, ctx))]
    async fn send_per_trigger(
        &self,
        trigger: Vec<u8>,
        ctx: PledgeCtx,
    ) -> Result<Vec<u8>, common::server_error::ServerError> {
        let url = format!("{}/.well-known/brski/tper", ctx.pledge_url);

        event!(tracing::Level::INFO, "Sending tPER to pledge at {}", url);

        let response = self
            .client
            .post(url)
            .header(
                ACCEPT,
                ctx.pledge_info.supported_token_type.as_content_type(),
            )
            .header(
                CONTENT_TYPE,
                ctx.pledge_info.data_interchance_format.as_content_type(),
            )
            .body(trigger)
            .send()
            .await?;

        event!(tracing::Level::INFO, "Received tPER response");

        event!(tracing::Level::INFO, "Verifying tPER response");

        if !response.status().is_success() {
            return Err(ServerError::BadResponse(
                "Sending PER to pledge failed".to_string(),
            ));
        }

        check_content_type(
            &response,
            ctx.pledge_info.supported_token_type.as_content_type(),
        )?;

        let response_data = common::util::read_body(response).await?;

        std::result::Result::Ok(response_data.to_vec())
    }

    #[tracing::instrument(skip(self, voucher, ctx))]
    async fn send_voucher(
        &self,
        voucher: Vec<u8>,
        ctx: PledgeCtx,
    ) -> Result<Vec<u8>, common::server_error::ServerError> {
        let url = format!("{}/.well-known/brski/svr", ctx.pledge_url);

        event!(
            tracing::Level::INFO,
            "Sending Voucher to pledge at: {}",
            url
        );
        //event!(tracing::Level::DEBUG, "Voucher: {}", voucher);

        let response = self
            .client
            .post(url)
            .header(
                CONTENT_TYPE,
                ctx.pledge_info.supported_voucher_type.as_content_type(),
            )
            .header(
                ACCEPT,
                ctx.pledge_info.supported_token_type.as_content_type(),
            )
            .body(voucher)
            .send()
            .await?;

        event!(tracing::Level::INFO, "Received response");

        if !response.status().is_success() {
            return Err(ServerError::BadResponse(format!(
                "Sending Voucher to pledge failed - Status: {}",
                response.status()
            )));
        }

        check_content_type(
            &response,
            ctx.pledge_info.supported_token_type.as_content_type(),
        )?;

        let response_data = common::util::read_body(response).await?;

        std::result::Result::Ok(response_data.to_vec())
    }

    #[tracing::instrument(skip(self, cacerts, ctx))]
    async fn send_ca_certs(
        &self,
        cacerts: Vec<u8>,
        ctx: PledgeCtx,
    ) -> Result<(), common::server_error::ServerError> {
        let url = format!("{}/.well-known/brski/scac", ctx.pledge_url);

        event!(
            tracing::Level::INFO,
            "Sending Wrapped CA Certs to pledge at: {}",
            url
        );
        //event!(tracing::Level::DEBUG, "Wrapped CA Certs: {}", cacerts);

        let response = self
            .client
            .post(url)
            // Section 7.7 sets no Accept: the response carries no artifact.
            .header(
                CONTENT_TYPE,
                ctx.pledge_info.supported_token_type.as_content_type(),
            )
            .body(cacerts)
            .send()
            .await?;

        event!(tracing::Level::INFO, "Received response");

        if !response.status().is_success() {
            return Err(ServerError::BadResponse(
                "Sending CA Certs to pledge failed".to_string(),
            ));
        }

        std::result::Result::Ok(())
    }

    #[tracing::instrument(skip(self, response, ctx))]
    async fn send_enroll_response(
        &self,
        response: Vec<u8>,
        ctx: PledgeCtx,
    ) -> Result<Vec<u8>, common::server_error::ServerError> {
        let url = format!("{}/.well-known/brski/ser", ctx.pledge_url);

        event!(
            tracing::Level::INFO,
            "Sending Registrar Enroll-Response to pledge at: {}",
            url
        );
        event!(
            tracing::Level::DEBUG,
            "Registrar-Enroll-Response: {:?}",
            response
        );

        let response = self
            .client
            .post(url)
            .header(CONTENT_TYPE, PKCS7_CERTS_ONLY)
            .header(
                ACCEPT,
                ctx.pledge_info.supported_token_type.as_content_type(),
            )
            .body(response)
            .send()
            .await?;

        event!(tracing::Level::INFO, "Received response");

        if !response.status().is_success() {
            return Err(ServerError::BadResponse(
                "Sending registrar enroll response to pledge failed".to_string(),
            ));
        }

        let response_body = common::util::read_body(response).await?;

        std::result::Result::Ok(response_body.to_vec())
    }

    #[tracing::instrument(skip(self, pledge))]
    async fn get_data_interchange_format(
        &self,
        pledge: DiscoveredPledge,
    ) -> Result<String, ServerError> {
        let url = format!("{}/.well-known/brski/dif", pledge.url);

        event!(
            tracing::Level::INFO,
            "Sending Data Interchange Format negotiation request to pledge at: {}",
            url
        );

        let response = self
            .client
            .get(url)
            .header(ACCEPT, "text/plain")
            .send()
            .await?;

        event!(tracing::Level::INFO, "Received response");

        not_found_or(&response, "data interchange format (/dif)")?;

        let response_body = String::from_utf8(common::util::read_body(response).await?)
            .map_err(|_| ServerError::BadResponse("Response is no text".to_string()))?;

        std::result::Result::Ok(response_body)
    }

    #[tracing::instrument(skip(self, pledge, format))]
    async fn get_pledge_info(
        &self,
        pledge: DiscoveredPledge,
        format: DataInterchangeFormat,
    ) -> Result<Vec<u8>, ServerError> {
        let url = format!("{}/.well-known/brski/pi", pledge.url);

        event!(
            tracing::Level::INFO,
            "Sending pledge info request to pledge at: {}",
            url
        );

        let response = self
            .client
            .get(url)
            .header(ACCEPT, format.as_content_type())
            .send()
            .await?;

        event!(tracing::Level::INFO, "Received response");

        not_found_or(&response, "pledge info (/pi)")?;

        let response_body = common::util::read_body(response).await?;

        std::result::Result::Ok(response_body.to_vec())
    }
}
