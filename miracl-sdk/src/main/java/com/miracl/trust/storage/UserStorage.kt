package com.miracl.trust.storage

/**
 * ## A type representing storage
 * Already registered users will be kept in it between app launches.
 *
 * > Methods of this interface must not be called outside the SDK, as they are intended
 * > for internal use only.
 *
 * **Threading & Concurrency:**
 * - All CRUD methods ([add], [update], [delete], [getUser], and [all]) are guaranteed to be
 *   invoked by the SDK on a background thread, so implementations may safely perform blocking
 *   I/O operations.
 * - Because SDK operations may run concurrently on different worker threads, implementations
 *   **must be thread-safe**.
 *
 * **Error Handling:**
 * - If a storage operation fails, implementations should throw an [Exception]. The SDK catches
 *   thrown exceptions and surfaces them wrapped in a [UserStorageException].
 *
 * **Uniqueness:**
 * - A stored user is uniquely identified by the composite key of [userId][UserDto.userId]
 *   and [projectId][UserDto.projectId].
 *
 * **Encryption:**
 * - Note that this interface does not provide any data encryption. Developers must ensure data
 *   is encrypted as needed.
 *
 * > By default, the SDK uses a concrete implementation of this interface
 * > [RoomUserStorage][com.miracl.trust.storage.room.RoomUserStorage].
 */
public interface UserStorage {
    /**
     * Prepares the user storage to be used.
     *
     * > Called once when the SDK is initialized (potentially on the main thread). Avoid performing
     * > blocking I/O operations here; instead, initialize storage lazily on the first read/write
     * > operation.
     */
    @Deprecated(
        message = "Storage initialization should be handled internally by the implementation (e.g., lazily on first access).",
        level = DeprecationLevel.WARNING
    )
    public fun loadStorage() {
    }

    /**
     * Adds a registered user to the user storage.
     *
     * @param user The registered user.
     * @throws Exception If a user with the same [userId][UserDto.userId] and [projectId][UserDto.projectId] already exists or the operation fails.
     */
    public fun add(user: UserDto)

    /**
     * Updates an existing registered user in the user storage.
     *
     * @param user The registered user to update.
     * @throws Exception If no matching user exists or the operation fails.
     */
    public fun update(user: UserDto)

    /**
     * Deletes a registered user and its identities from the user storage.
     *
     * If no matching user exists, this operation should be a no-op.
     *
     * @param user The registered user to delete.
     */
    public fun delete(user: UserDto)

    /**
     * Retrieves a registered user from the user storage.
     *
     * @param userId The identifier of the user.
     * @param projectId The unique identifier of the MIRACL Trust project associated with the user.
     * @return The matching [UserDto], or `null` if no such user exists.
     */
    public fun getUser(userId: String, projectId: String): UserDto?

    /**
     * Retrieves all registered users from the user storage.
     *
     * @return A list of all stored users, or an empty list if none exist.
     */
    public fun all(): List<UserDto>
}
