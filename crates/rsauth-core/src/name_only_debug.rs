//! `Debug` for types that hold ports, keys, or limiter state: the type's name and nothing else, so
//! an application can derive `Debug` on a struct that holds them.

macro_rules! name_only_debug {
    ($($type:ty),+ $(,)?) => {
        $(impl std::fmt::Debug for $type {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.debug_struct(stringify!($type)).finish_non_exhaustive()
            }
        })+
    };
}

pub(crate) use name_only_debug;
