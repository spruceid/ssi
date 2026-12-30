pub const fn is_url_safe_base64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
}

/// [`Vec::retain_mut`] with a fallible predicate.
pub trait TryRetainMut {
    type Item;

    /// Keeps the items for which `f` returns `Ok(true)`, stopping at the first
    /// error.
    ///
    /// `f` also gets the number of items kept before the current one, which
    /// is the index the item has once the others are removed.
    fn try_retain_mut<E>(
        &mut self,
        f: impl FnMut(usize, &mut Self::Item) -> Result<bool, E>,
    ) -> Result<(), E>;
}

impl<T> TryRetainMut for Vec<T> {
    type Item = T;

    fn try_retain_mut<E>(
        &mut self,
        mut f: impl FnMut(usize, &mut Self::Item) -> Result<bool, E>,
    ) -> Result<(), E> {
        let mut result = Ok(());

        let mut kept = 0;
        self.retain_mut(|t| {
            if result.is_ok() {
                match f(kept, t) {
                    Ok(retain) => {
                        if retain {
                            kept += 1;
                        }
                        retain
                    }
                    Err(e) => {
                        result = Err(e);
                        false
                    }
                }
            } else {
                true
            }
        });

        result
    }
}
