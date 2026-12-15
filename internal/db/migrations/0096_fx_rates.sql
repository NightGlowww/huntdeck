-- Exchange rates, for showing earnings in US dollars: the European Central
-- Bank's daily reference rates (working days), as units of each currency
-- per euro. A payment is converted at the rate of its award day, or the
-- last working day before it; rates of a past day never change, so each
-- payment's conversion is fixed once its day's rate is in.
CREATE TABLE fx_rates (
    currency TEXT NOT NULL,
    day      TEXT NOT NULL, -- YYYY-MM-DD
    per_eur  REAL NOT NULL,
    PRIMARY KEY (currency, day)
) STRICT, WITHOUT ROWID;
