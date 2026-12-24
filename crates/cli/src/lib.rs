mod cli;
pub mod config;
mod layering;
mod masa_config;
mod pledge_config;
mod registrar_agent_config;
mod registrar_config;
mod util;
mod validate;

pub use cli::Command;

use clap::Parser;
use cli::Cli;
use common::error::AppError;
use config::Config;
use layering::get_layered_configs;

pub fn parse_args() -> Cli {
    Cli::parse()
}

pub fn get_config() -> anyhow::Result<Config, AppError> {
    let config = get_layered_configs()?;
    Ok(config)
}

#[cfg(test)]
// figment::Jail closures must return figment::Error, which is large.
#[allow(clippy::result_large_err)]
mod tests {
    use super::*;
    use validate::Validate;

    #[test]

    fn it_correctly_sets_defaults() {
        figment::Jail::expect_with(|jail| {
            jail.create_file(
                "Config.toml",
                r#"
                [registrar]
                port = "8080"
            "#,
            )?;

            let config = get_config().unwrap();

            assert_eq!(config.registrar.port, "8080");
            assert_eq!(config.masa.port, "3000");
            assert_eq!(config.pledge.port, "3002");
            assert_eq!(config.pledge.idev_id, "example-pledge-id");
            assert!(config.pledge.mdns_advertise);
            assert!(!config.registrar_agent.autodiscover);
            assert_eq!(config.registrar_agent.autodiscover_timeout_ms, 3000);
            assert_eq!(config.registrar_agent.autodiscover_max_pledges, 16);

            Ok(())
        })
    }

    #[test]
    fn it_refuses_a_misspelled_key() {
        figment::Jail::expect_with(|jail| {
            jail.create_file(
                "Config.toml",
                r#"
                [registrar]
                masa_ca_certificat = "somewhere.pem"
            "#,
            )?;
            let error = format!("{:?}", get_config().unwrap_err());
            assert!(error.contains("masa_ca_certificat"), "{error}");
            Ok(())
        });
    }

    #[test]
    fn it_parses_the_complete_config() {
        figment::Jail::expect_with(|jail| {
            jail.create_file(
                "Config.toml",
                r#"
                [registrar]
                port = "8080"
                [masa]
                port = "8081"
                [pledge]
                port = "8082"
                idev_id = "example" 
                mdns_advertise = false
                [registrar_agent]
                port = "8083"
                bootstrap_serials = ["example"]
                autodiscover = true
                autodiscover_timeout_ms = 500
                autodiscover_max_pledges = 2
            "#,
            )?;

            let config = get_config().unwrap();

            assert_eq!(config.registrar.port, "8080");
            assert_eq!(config.masa.port, "8081");
            assert_eq!(config.pledge.port, "8082");
            assert_eq!(config.pledge.idev_id, "example");
            assert_eq!(config.registrar_agent.port, "8083");
            assert_eq!(config.registrar_agent.bootstrap_serials, vec!["example"]);
            assert!(config.registrar_agent.autodiscover);
            assert!(!config.pledge.mdns_advertise);
            assert_eq!(config.registrar_agent.autodiscover_timeout_ms, 500);
            assert_eq!(config.registrar_agent.autodiscover_max_pledges, 2);

            Ok(())
        });
    }

    #[test]
    fn it_parses_registrar_agent_list_and_masa_options() {
        figment::Jail::expect_with(|jail| {
            jail.create_file(
                "Config.toml",
                r#"
                [registrar]
                reg_agt_ee_cert = "agents/a.cert"
                reg_agt_ee_certs = ["agents/b.cert", "agents/c.cert"]
                masa_url_override = true
                masa_allowed_hosts = ["masa.example.com", "masa2.example.com:8443"]
            "#,
            )?;

            let config = get_config().unwrap();
            let r = &config.registrar;
            let dir = jail.directory();
            // The single value keeps working; the list comes on top, relative to the file.
            assert_eq!(r.reg_agt_ee_cert.relative(), dir.join("agents/a.cert"));
            let list: Vec<_> = r.reg_agt_ee_certs.iter().map(|c| c.relative()).collect();
            assert_eq!(list, [dir.join("agents/b.cert"), dir.join("agents/c.cert")]);
            assert!(r.masa_url_override);
            assert_eq!(
                r.masa_allowed_hosts,
                ["masa.example.com", "masa2.example.com:8443"]
            );

            jail.create_file("Config.toml", "[registrar]\nport = \"8080\"\n")?;
            let r = get_config().unwrap().registrar;
            assert!(r.reg_agt_ee_certs.is_empty());
            assert!(!r.masa_url_override);
            assert!(r.masa_allowed_hosts.is_empty());
            Ok(())
        })
    }

    #[test]
    fn it_validates_the_discovery_options() {
        figment::Jail::expect_with(|jail| {
            jail.create_file("cert.pem", "")?;
            let file = || figment::value::magic::RelativePathBuf::from("cert.pem");

            let mut pledge = config::PledgeConfig {
                idevid_certificate: file(),
                idevid_privkey: file(),
                vendor_ca_certificate: file(),
                ..Default::default()
            };
            pledge.validate().unwrap();
            pledge.idev_id = "bad\nserial".to_owned();
            assert!(pledge.validate().is_err());
            pledge.mdns_advertise = false;
            pledge.validate().unwrap();

            let mut agent = config::RegistrarAgentConfig {
                ee_certificate: file(),
                ee_key: file(),
                registrar_certificate: file(),
                registrar_ca_certificate: file(),
                autodiscover: true,
                bootstrap_serials: vec!["00-D0-E5-F2-00-02".to_owned()],
                ..Default::default()
            };
            agent.validate().unwrap();
            for (timeout, max) in [(0, 16), (60_001, 16), (3000, 0), (3000, 1025)] {
                agent.autodiscover_timeout_ms = timeout;
                agent.autodiscover_max_pledges = max;
                assert!(agent.validate().is_err(), "{timeout} ms, {max} pledges");
            }
            agent.autodiscover_timeout_ms = 3000;
            agent.autodiscover_max_pledges = 16;
            agent.bootstrap_serials = vec!["x".repeat(64)];
            assert!(agent.validate().is_err());
            agent.autodiscover = false;
            agent.validate().unwrap();

            Ok(())
        })
    }

    #[test]
    fn it_parses_incomplete_config() {
        figment::Jail::expect_with(|jail| {
            jail.create_file(
                "Config.toml",
                r#"
                [registrar]
                port = "8080"
            "#,
            )?;

            let config = get_config().unwrap();

            assert_eq!(config.registrar.port, "8080");

            Ok(())
        })
    }
}
