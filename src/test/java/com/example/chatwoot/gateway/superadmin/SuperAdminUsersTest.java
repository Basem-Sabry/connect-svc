package com.example.chatwoot.gateway.superadmin;

import com.example.chatwoot.gateway.session.GatewaySession;
import com.example.chatwoot.gateway.session.SessionStore;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Users and memberships.
 *
 * <p>Several of these pin down refusals that protect the operator from locking themselves out,
 * and one pins down a Chatwoot behaviour that is easy to misread: posting an email that already
 * exists returns the EXISTING user with a success status, so "created" has to be distinguished
 * from "matched" or the operator is told they made something they did not.
 */
@SpringBootTest
@AutoConfigureMockMvc
class SuperAdminUsersTest {

    private static final String COOKIE = "CWGW_SESSION";

    @Autowired
    private MockMvc mvc;

    @Autowired
    private SessionStore sessions;

    @MockitoBean
    private UserDirectory directory;

    @MockitoBean
    private PlatformApiClient platform;

    private String superAdmin;
    private String agent;

    @BeforeEach
    void setUp() {
        List<GatewaySession.AccountMembership> two = List.of(
                new GatewaySession.AccountMembership(1L, "Acme", "administrator"),
                new GatewaySession.AccountMembership(2L, "Globex", "agent"));

        superAdmin = sessions.create("tok", "pub", 1L, 1L, "Dana", "dana@example.com",
                "administrator", two, true).id();
        agent = sessions.create("tok", "pub", 2L, 1L, "Sam", "sam@example.com",
                "agent", List.of(two.get(0)), false).id();

        when(directory.isAvailable()).thenReturn(true);
        when(directory.findByEmail(anyString())).thenReturn(Optional.empty());
    }

    private static JsonNode json(String raw) {
        return JsonMapper.builder().build().readTree(raw);
    }

    private static Map<String, Object> user(long id, String email) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", id);
        row.put("name", "Sam");
        row.put("email", email);
        row.put("superAdmin", false);
        row.put("manageable", true);
        row.put("memberships", List.of());
        return row;
    }

    @Test
    void refusesAnOrdinaryUserOnEveryVerb() throws Exception {
        mvc.perform(get("/api/superadmin/users").cookie(new Cookie(COOKIE, agent)))
                .andExpect(status().isForbidden());
        mvc.perform(post("/api/superadmin/users").cookie(new Cookie(COOKIE, agent))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"X\",\"email\":\"x@y.com\",\"password\":\"secret123\"}"))
                .andExpect(status().isForbidden());
        mvc.perform(delete("/api/superadmin/users/37").cookie(new Cookie(COOKIE, agent)))
                .andExpect(status().isForbidden());

        verify(platform, never()).createUser(any());
        verify(platform, never()).deleteUser(anyLong());
    }

    @Test
    void listsUsersWithTheirMemberships() throws Exception {
        Map<String, Object> row = user(37L, "sam@example.com");
        row.put("memberships", List.of(Map.of("accountId", 1L, "accountName", "Acme", "role", "agent")));
        when(directory.list(null, 1, 25)).thenReturn(new UserDirectory.Page(List.of(row), 1, 1, 25));

        mvc.perform(get("/api/superadmin/users").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(1))
                .andExpect(jsonPath("$.users[0].memberships[0].accountName").value("Acme"));
    }

    @Test
    void answersNotFoundForAUserThatDoesNotExist() throws Exception {
        when(directory.find(404L)).thenReturn(Optional.empty());

        mvc.perform(get("/api/superadmin/users/404").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isNotFound());
    }

    @Test
    void createsAUser() throws Exception {
        when(platform.createUser(any()))
                .thenReturn(json("{\"id\":40,\"name\":\"New\",\"email\":\"new@example.com\"}"));

        mvc.perform(post("/api/superadmin/users").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"New\",\"email\":\"new@example.com\",\"password\":\"secret123\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.id").value(40))
                .andExpect(jsonPath("$.alreadyExisted").value(false));
    }

    /**
     * Chatwoot's create is {@code User.from_email(...) || User.new(...)}, so an existing address
     * comes back as that user with a success status. Reporting it as a creation would have the
     * operator believe they had added somebody new.
     */
    @Test
    void saysSoWhenTheEmailAlreadyBelongedToSomeone() throws Exception {
        when(directory.findByEmail("sam@example.com")).thenReturn(Optional.of(user(37L, "sam@example.com")));
        when(platform.createUser(any()))
                .thenReturn(json("{\"id\":37,\"name\":\"Sam\",\"email\":\"sam@example.com\"}"));

        mvc.perform(post("/api/superadmin/users").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Sam\",\"email\":\"sam@example.com\",\"password\":\"secret123\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(37))
                .andExpect(jsonPath("$.alreadyExisted").value(true));
    }

    @Test
    void rejectsAUserWithAnUnusableEmailOrNoPassword() throws Exception {
        mvc.perform(post("/api/superadmin/users").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"X\",\"email\":\"not-an-email\",\"password\":\"secret123\"}"))
                .andExpect(status().isBadRequest());

        mvc.perform(post("/api/superadmin/users").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"X\",\"email\":\"x@y.com\",\"password\":\"\"}"))
                .andExpect(status().isBadRequest());

        verify(platform, never()).createUser(any());
    }

    @Test
    void sendsOnlyTheFieldsThatChanged() throws Exception {
        when(platform.updateUser(eq(37L), any())).thenReturn(json("{\"id\":37,\"name\":\"Renamed\"}"));

        mvc.perform(patch("/api/superadmin/users/37").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"Renamed\"}"))
                .andExpect(status().isOk());

        verify(platform).updateUser(37L, Map.of("name", "Renamed"));
    }

    @Test
    void refusesAnUpdateThatChangesNothing() throws Exception {
        mvc.perform(patch("/api/superadmin/users/37").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isBadRequest());

        verify(platform, never()).updateUser(anyLong(), any());
    }

    /** Deleting the account you are signed in as destroys the session making the request. */
    @Test
    void refusesToDeleteTheOperatorsOwnAccount() throws Exception {
        mvc.perform(delete("/api/superadmin/users/1").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.message").value(
                        org.hamcrest.Matchers.containsString("cannot delete the account you are signed in as")));

        verify(platform, never()).deleteUser(anyLong());
    }

    @Test
    void queuesDeletionOfAnotherUser() throws Exception {
        mvc.perform(delete("/api/superadmin/users/37").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isAccepted());

        verify(platform).deleteUser(37L);
    }

    @Test
    void addsAMembership() throws Exception {
        when(directory.find(37L)).thenReturn(Optional.of(user(37L, "sam@example.com")));

        mvc.perform(put("/api/superadmin/users/37/memberships").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"accountId\":2,\"role\":\"administrator\"}"))
                .andExpect(status().isOk());

        verify(platform).putMembership(2L, 37L, "administrator");
    }

    /** An unknown role would be stored by Chatwoot's enum assignment as a failure, or worse. */
    @Test
    void rejectsARoleChatwootDoesNotHave() throws Exception {
        mvc.perform(put("/api/superadmin/users/37/memberships").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"accountId\":2,\"role\":\"owner\"}"))
                .andExpect(status().isBadRequest());

        verify(platform, never()).putMembership(anyLong(), anyLong(), anyString());
    }

    @Test
    void removesAMembership() throws Exception {
        when(directory.find(37L)).thenReturn(Optional.of(user(37L, "sam@example.com")));

        mvc.perform(delete("/api/superadmin/users/37/memberships/2")
                        .cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk());

        verify(platform).removeMembership(2L, 37L);
    }

    /**
     * The operator has two memberships here, so removing one is allowed. Removing their LAST one
     * is not - it would strip their own access mid-session and look like a bug.
     */
    @Test
    void refusesToRemoveTheOperatorsLastMembership() throws Exception {
        String single = sessions.create("tok", "pub", 9L, 1L, "Solo", "solo@example.com",
                "administrator",
                List.of(new GatewaySession.AccountMembership(1L, "Acme", "administrator")), true).id();

        mvc.perform(delete("/api/superadmin/users/9/memberships/1").cookie(new Cookie(COOKIE, single)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.message").value(
                        org.hamcrest.Matchers.containsString("own last account membership")));

        verify(platform, never()).removeMembership(anyLong(), anyLong());
    }

    @Test
    void reportsAMissingDatabaseAsUnavailable() throws Exception {
        when(directory.list(any(), anyInt(), anyInt()))
                .thenThrow(new AccountDirectory.DirectoryUnavailable());

        mvc.perform(get("/api/superadmin/users").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.message").value(
                        org.hamcrest.Matchers.containsString("gateway.chatwoot-db")));
    }
}
